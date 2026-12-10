//! Runtime implementation of clean-room autoresearch bootstrapping, evaluation, variant inspection,
//! checkout, held-out checks, and winner adoption.

use super::*;
use crate::autoresearch::{
    check_safe_rel_path, extract_variant_bundle, materialize_variant_bundle, parse_eval_output, store_bundle_diff,
    GlobPolicy, ParsedEval,
};
use crate::rtools::autoresearch::{
    BootstrapReceipt, EvalSubmitOutcome, EvalSubmitReq, HoldoutAdoptReceipt, HoldoutRunResult,
};
use ferret_core::autoresearch_state::{AutoresearchSpec, AutoresearchState, VariantBundle, VariantFileOp};
use ferret_core::event::{ToolStatus, META_EXIT_CODE};
use ferret_tools::{Body, Tool, ToolCtx};
use serde_json::{json, Map};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

pub(super) const ISLAND_EPISODE_FILE: &str = "island_episode.json";
static EVAL_COUNTER: AtomicU64 = AtomicU64::new(1);
const TAIL_LINES: usize = 20;
const TAIL_CHARS: usize = 300;

struct RawEvalRun {
    exit_code: Option<i64>,
    ok_exit: bool,
    interrupted: bool,
    duration_note: String,
    blob: Option<BlobRef>,
    tail: String,
    parsed: Result<ParsedEval, String>,
}

fn format_tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let skip = lines.len().saturating_sub(TAIL_LINES);
    let mut out = String::new();
    if skip > 0 {
        out.push_str(&format!("| … {skip} earlier lines in stored output\n"));
    }
    for l in lines.iter().skip(skip) {
        out.push_str(&format!("| {}\n", texts::cut(l, TAIL_CHARS)));
    }
    out
}

impl Inner {
    pub(super) fn eval_lock_for(&self, mission: &MissionId) -> Arc<tokio::sync::Mutex<()>> {
        let mut st = self.st();
        st.eval_locks
            .entry(mission.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Resolve any frozen paths inside `workspace` when `mission` has an initialized autoresearch spec.
    pub(super) fn autoresearch_frozen_paths(&self, mission: &MissionId, workspace: &Path) -> Vec<String> {
        let journal = Journal::new(self.paths.journal(mission), self.key.clone());
        let Ok(state) = journal.state() else { return Vec::new() };
        let Some(spec) = &state.autoresearch.spec else { return Vec::new() };
        let Ok(policy) = GlobPolicy::compile(&spec.mutable_globs, &spec.frozen_globs) else {
            return Vec::new();
        };
        policy.protected_paths_in(workspace)
    }

    fn mission_and_meta(&self, session: &SessionId) -> Result<(MissionId, SessionMeta), String> {
        let st = self.st();
        let k = st.known.get(session).ok_or_else(|| no_session(session))?;
        Ok((k.meta.mission.clone(), k.meta.clone()))
    }

    fn load_autoresearch_state(&self, mission: &MissionId) -> Result<(AutoresearchState, GlobPolicy), String> {
        let journal = Journal::new(self.paths.journal(mission), self.key.clone());
        let state = journal.state().map_err(|e| format!("Cannot read mission journal: {e}"))?;
        let Some(spec) = &state.autoresearch.spec else {
            return Err("Autoresearch is not initialized for this mission.".into());
        };
        let policy = GlobPolicy::compile(&spec.mutable_globs, &spec.frozen_globs)?;
        Ok((state.autoresearch, policy))
    }

    fn load_seed_files(&self, mission: &MissionId) -> Result<(PathBuf, workcopy::Manifest), String> {
        let seed_dir = self.paths.autoresearch_seed_dir(mission);
        let manifest_path = self.paths.autoresearch_seed_manifest(mission);
        if !seed_dir.is_dir() || !manifest_path.is_file() {
            return Err("The frozen Phase-0 seed snapshot is missing on disk.".into());
        }
        let raw = std::fs::read_to_string(&manifest_path)
            .map_err(|e| format!("Cannot read autoresearch seed manifest: {e}"))?;
        let manifest: workcopy::Manifest =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid autoresearch seed manifest: {e}"))?;
        Ok((seed_dir, manifest))
    }

    fn load_variant_bundle(&self, ar: &AutoresearchState, variant_id: &str) -> Result<VariantBundle, String> {
        let Some(v) = ar.variant(variant_id) else {
            return Err(format!("Unknown variant `{variant_id}`."));
        };
        if v.id == "v0" {
            return Ok(VariantBundle::default());
        }
        let bytes = self
            .blobs
            .read_all(&v.bundle_blob)
            .map_err(|e| format!("Cannot read stored bundle for `{variant_id}`: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("Corrupt bundle for `{variant_id}`: {e}"))
    }

    /// Materialize `variant_id` onto an existing working copy directory (`copy_dir`).
    pub(super) async fn materialize_variant_into_copy(
        &self,
        mission: &MissionId,
        copy_dir: &Path,
        variant_id: &str,
    ) -> Result<usize, String> {
        let (ar, policy) = self.load_autoresearch_state(mission)?;
        let bundle = self.load_variant_bundle(&ar, variant_id)?;
        let count = bundle.files.len();
        if variant_id == "v0" && count == 0 {
            // Still reset mutable globs if copy_dir was dirty; for a brand-new copy of workspace at v0,
            // materialize_variant_bundle is a fast no-op check.
        }
        let (seed_dir, manifest) = self.load_seed_files(mission)?;
        let blobs = self.blobs.clone();
        let copy_owned = copy_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            materialize_variant_bundle(&seed_dir, &manifest, &copy_owned, &bundle, &blobs, &policy)
        })
        .await
        .map_err(|e| format!("Variant materialization failed: {e}"))??;
        Ok(count)
    }

    /// Execute `command` inside a clean ephemeral clone of `seed_dir` overlaid ONLY with `bundle`,
    /// serialized per mission under `eval_lock`.
    #[allow(clippy::too_many_arguments)]
    async fn run_clean_eval(
        &self,
        mission: &MissionId,
        session_meta: &SessionMeta,
        ctx: &ToolCtx,
        seed_dir: &Path,
        seed_manifest: &workcopy::Manifest,
        bundle: &VariantBundle,
        policy: &GlobPolicy,
        command: &str,
        timeout_s: u64,
        split: &str,
        variant_label: &str,
    ) -> Result<RawEvalRun, String> {
        let eval_lock = self.eval_lock_for(mission);
        let _guard = eval_lock.lock().await;
        if ctx.cancel.is_cancelled() {
            return Err("Interrupted before evaluation started.".into());
        }

        let seq = EVAL_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let mission_copies = self.paths.mission_copies(mission);
        let eval_ws = mission_copies.join(format!("eval-ws-{seq}"));
        let eval_tmp = mission_copies.join(format!("eval-tmp-{seq}"));

        let limits = workcopy::Limits {
            max_files: self.config.agents.copy_max_files,
            max_bytes: self.config.agents.copy_max_mb.saturating_mul(1024 * 1024),
        };
        let seed_owned = seed_dir.to_path_buf();
        let manifest_owned = seed_manifest.clone();
        let bundle_owned = bundle.clone();
        let policy_owned = policy.clone();
        let blobs = self.blobs.clone();
        let ws_prep = eval_ws.clone();
        let tmp_prep = eval_tmp.clone();

        let prep = tokio::task::spawn_blocking(move || -> Result<(PathBuf, PathBuf), String> {
            ensure_private_dir(&mission_copies).map_err(|e| format!("Cannot create copies dir: {e}"))?;
            let _ = std::fs::remove_dir_all(&ws_prep);
            let _ = std::fs::remove_dir_all(&tmp_prep);
            ensure_private_dir(&tmp_prep).map_err(|e| format!("Cannot create eval tmp dir: {e}"))?;
            workcopy::make(&seed_owned, &ws_prep, &limits, &|_| Ok(()))?;
            materialize_variant_bundle(&seed_owned, &manifest_owned, &ws_prep, &bundle_owned, &blobs, &policy_owned)?;
            let canon_ws = std::fs::canonicalize(&ws_prep).map_err(|e| format!("Cannot resolve eval copy: {e}"))?;
            let canon_tmp = std::fs::canonicalize(&tmp_prep).map_err(|e| format!("Cannot resolve eval tmp: {e}"))?;
            Ok((canon_ws, canon_tmp))
        })
        .await
        .map_err(|e| format!("Failed preparing clean evaluation room: {e}"))?;

        let (canon_ws, canon_tmp) = match prep {
            Ok(pair) => pair,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&eval_ws);
                let _ = std::fs::remove_dir_all(&eval_tmp);
                return Err(e);
            }
        };

        let role = self
            .packs
            .role(Some(&session_meta.pack), Some(&session_meta.role))
            .cloned()
            .map_err(|e| format!("Cannot resolve session role: {e}"))?;
        let mut sb_cfg = with_copies(
            sandbox_cfg_for(&self.config.sandbox, &role, &canon_ws, &self.models().configs()),
            &self.paths.copies_dir(),
            Some(&session_meta.workspace),
        );
        // Also protect root workspace if `session_meta` was itself a child (`copy_of`).
        if let Some(orig) = &session_meta.copy_of {
            if !sb_cfg.protected_paths.contains(orig) {
                sb_cfg.protected_paths.push(orig.clone());
            }
        }
        for frozen in policy.protected_paths_in(&canon_ws) {
            if !sb_cfg.protected_paths.contains(&frozen) {
                sb_cfg.protected_paths.push(frozen);
            }
        }
        let port = self.proxy.session_port(&ctx.session);
        let jobs_dir = self.paths.session_dir(&ctx.session).join("jobs");
        let sandbox = match Sandbox::new(&sb_cfg, &canon_ws, &canon_tmp, &self.paths.home, port)
            .and_then(|s| s.with_jobs_dir(&jobs_dir))
            .map(|s| s.with_network_mode(self.config.network.mode))
        {
            Ok(sb) => Arc::new(sb),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&eval_ws);
                let _ = std::fs::remove_dir_all(&eval_tmp);
                return Err(format!("Cannot configure clean evaluation sandbox: {e}"));
            }
        };

        let metrics_json_path = canon_tmp.join("ferret_eval_metrics.json");
        let mut inside = ctx.clone();
        inside.workspace = canon_ws;
        inside.tmp_dir = canon_tmp;
        inside.sandbox = sandbox;
        let mut env_map = (*ctx.env).clone();
        env_map.insert("FERRET_EVAL_SPLIT".into(), split.to_string());
        env_map.insert("FERRET_VARIANT_ID".into(), variant_label.to_string());
        env_map.insert("FERRET_EVAL_JSON".into(), metrics_json_path.display().to_string());
        inside.env = Arc::new(env_map);

        let mut args = Map::new();
        args.insert("command".into(), json!(command));
        args.insert("timeout_s".into(), json!(timeout_s));

        let out = ferret_tools::bash::Bash.run(&inside, &args).await;
        let exit_code = out.meta.get(META_EXIT_CODE).and_then(serde_json::Value::as_i64);
        let ok_exit = out.status == ToolStatus::Ok && exit_code == Some(0);
        let interrupted = out.status == ToolStatus::Interrupted;
        let duration_note = out.more.first().cloned().unwrap_or_else(|| out.outcome.clone());

        let (blob, full_text) = match &out.body {
            Body::Raw(bytes) => match ferret_tools::view::store_text(&self.blobs, bytes) {
                Ok((b, norm)) => (Some(b), norm.text),
                Err(_) => (None, String::from_utf8_lossy(bytes).into_owned()),
            },
            Body::Message(m) => {
                let b = ferret_tools::view::store_text(&self.blobs, m.as_bytes()).ok().map(|(b, _)| b);
                (b, m.clone())
            }
            Body::View { text, .. } | Body::ProducedView { text, .. } => (None, text.clone()),
        };

        if let Some(b) = &blob {
            self.st().extra_outputs.insert((mission.clone(), b.id.clone()));
        }

        let parsed = if ok_exit {
            parse_eval_output(Some(&metrics_json_path), &full_text)
        } else {
            Err(format!("command ended with {} ({})", out.outcome, duration_note))
        };

        let tail = format_tail(&full_text);
        let ws_rm = eval_ws;
        let tmp_rm = eval_tmp;
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_dir_all(ws_rm);
            let _ = std::fs::remove_dir_all(tmp_rm);
        })
        .await;

        Ok(RawEvalRun {
            exit_code,
            ok_exit,
            interrupted,
            duration_note,
            blob,
            tail,
            parsed,
        })
    }

    pub(super) async fn autoresearch_bootstrap_impl(
        self: &Arc<Self>,
        session: &SessionId,
        ctx: &ToolCtx,
        spec: AutoresearchSpec,
        _summary: String,
    ) -> Result<BootstrapReceipt, String> {
        self.check_open()?;
        let (mission, meta) = self.mission_and_meta(session)?;
        if meta.parent.is_some() {
            return Err("Only the root session of a mission can initialize autoresearch.".into());
        }
        let policy = GlobPolicy::compile(&spec.mutable_globs, &spec.frozen_globs)?;
        let role = self.packs.role(Some(&meta.pack), Some(&meta.role))?.clone();
        let source = std::fs::canonicalize(&meta.workspace)
            .map_err(|e| format!("Cannot resolve workspace {}: {e}", meta.workspace))?;

        let mut judge_cfg = sandbox_cfg_for(&self.config.sandbox, &role, &source, &self.models().configs());
        judge_cfg.mode = ferret_core::config::SandboxMode::None;
        let home = self.paths.home.clone();
        let tmp = self.paths.session_tmp(session);
        let seed_dir = self.paths.autoresearch_seed_dir(&mission);
        let manifest_path = self.paths.autoresearch_seed_manifest(&mission);
        let limits = workcopy::Limits {
            max_files: self.config.agents.copy_max_files,
            max_bytes: self.config.agents.copy_max_mb.saturating_mul(1024 * 1024),
        };

        let seed_dir_clone = seed_dir.clone();
        let manifest_path_clone = manifest_path.clone();
        let source_clone = source.clone();
        let made = tokio::task::spawn_blocking(move || -> Result<workcopy::Made, String> {
            if let Some(parent) = seed_dir_clone.parent() {
                ensure_private_dir(parent).map_err(|e| format!("Cannot create mission dir: {e}"))?;
            }
            let _ = std::fs::remove_dir_all(&seed_dir_clone);
            let _ = std::fs::remove_file(&manifest_path_clone);
            let judge = Sandbox::new(&judge_cfg, &source_clone, &tmp, &home, None)
                .map_err(|e| format!("Cannot initialize copy sandbox check: {e}"))?;
            let made = workcopy::make(&source_clone, &seed_dir_clone, &limits, &|real| judge.check_read(real).map(|_| ()))?;
            write_json_atomic(&manifest_path_clone, &made.manifest)
                .map_err(|e| format!("Cannot write seed manifest: {e}"))?;
            Ok(made)
        })
        .await
        .map_err(|e| format!("Seed snapshot failed: {e}"))??;

        let empty_bundle = VariantBundle::default();
        let run = self
            .run_clean_eval(
                &mission,
                &meta,
                ctx,
                &seed_dir,
                &made.manifest,
                &empty_bundle,
                &policy,
                &spec.eval_train_cmd,
                spec.eval_timeout_s,
                "train",
                "v0",
            )
            .await;

        let cleanup_seed = || {
            let sd = seed_dir.clone();
            let mp = manifest_path.clone();
            let _ = std::fs::remove_dir_all(sd);
            let _ = std::fs::remove_file(mp);
        };

        let run = match run {
            Ok(r) => r,
            Err(e) => {
                cleanup_seed();
                return Err(e);
            }
        };
        if run.interrupted {
            cleanup_seed();
            return Err("Interrupted while running seed baseline evaluation.".into());
        }
        let parsed = match run.parsed {
            Ok(p) => p,
            Err(why) => {
                cleanup_seed();
                let handle = run.blob.as_ref().map_or_else(String::new, |b| format!(" (complete output {})", b.handle()));
                return Err(format!(
                    "BootstrapGate refused `autoresearch_init`: seed `eval_train_cmd` failed in a clean copy — {why}{handle}\nFix the evaluation script or environment and call `autoresearch_init` again.\n{}",
                    run.tail
                ));
            }
        };
        let seed_eval_blob = match run.blob {
            Some(b) => b,
            None => ferret_tools::view::store_text(&self.blobs, b"{}\n")
                .map_err(|e| format!("Cannot store seed evaluation blob: {e}"))?
                .0,
        };
        let bundle_bytes = serde_json::to_vec(&empty_bundle).map_err(|e| e.to_string())?;
        let seed_bundle_blob = self
            .blobs
            .put_bytes(&bundle_bytes)
            .map_err(|e| format!("Cannot store seed bundle blob: {e}"))?
            .id;

        Ok(BootstrapReceipt {
            seed_score: parsed.score,
            seed_passed: parsed.passed,
            seed_metrics: parsed.metrics,
            seed_bundle_blob,
            seed_eval_blob,
            eval_tail: run.tail,
            duration_note: run.duration_note,
        })
    }

    pub(super) async fn autoresearch_eval_candidate_impl(
        self: &Arc<Self>,
        session: &SessionId,
        ctx: &ToolCtx,
        req: EvalSubmitReq,
    ) -> Result<EvalSubmitOutcome, String> {
        self.check_open()?;
        let (mission, meta) = self.mission_and_meta(session)?;
        if meta.copy_of.is_none() {
            return Err("`eval_submit` requires an isolated island working copy.".into());
        }
        let copy_dir = PathBuf::from(&meta.workspace);
        if !copy_dir.is_dir() {
            return Err("Island working copy directory no longer exists.".into());
        }
        let (ar, policy) = self.load_autoresearch_state(&mission)?;
        let spec = ar.spec.as_ref().ok_or_else(|| "Autoresearch is not initialized.".to_string())?.clone();
        let (seed_dir, seed_manifest) = self.load_seed_files(&mission)?;

        let primary_parent = req.parent_variants.first().cloned().unwrap_or_else(|| "v0".to_string());
        let parent_bundle = self.load_variant_bundle(&ar, &primary_parent)?;

        let blobs = self.blobs.clone();
        let policy_clone = policy.clone();
        let manifest_clone = seed_manifest.clone();
        let copy_clone = copy_dir.clone();
        let parents_clone = req.parent_variants.clone();
        let seed_dir_for_diff = seed_dir.clone();
        let parent_bundle_for_diff = parent_bundle.clone();
        let primary_parent_label = primary_parent.clone();

        let (bundle, diff_blob) = tokio::task::spawn_blocking(move || -> Result<(VariantBundle, Option<BlobRef>), String> {
            let (bundle, _changes) = extract_variant_bundle(
                &seed_dir_for_diff,
                &manifest_clone,
                &copy_clone,
                &blobs,
                &policy_clone,
                parents_clone,
            )?;
            if bundle.files == parent_bundle_for_diff.files {
                return Err(format!(
                    "No file changes detected in `mutable_globs` relative to parent variant `{primary_parent_label}`. Implement your change in `{}` before calling `eval_submit`.",
                    policy_clone.mutable_globs().join(", ")
                ));
            }
            let diff = store_bundle_diff(
                &seed_dir_for_diff,
                &blobs,
                &primary_parent_label,
                &parent_bundle_for_diff,
                "candidate",
                &bundle,
            );
            Ok((bundle, diff))
        })
        .await
        .map_err(|e| format!("Cannot inspect working copy changes: {e}"))??;

        if let Some(d) = &diff_blob {
            self.st().extra_outputs.insert((mission.clone(), d.id.clone()));
        }

        let next_label = format!("v{}", ar.variants.len());
        let run = self
            .run_clean_eval(
                &mission,
                &meta,
                ctx,
                &seed_dir,
                &seed_manifest,
                &bundle,
                &policy,
                &spec.eval_train_cmd,
                spec.eval_timeout_s,
                "train",
                &next_label,
            )
            .await?;

        if run.interrupted {
            return Err("Evaluation interrupted.".into());
        }

        match run.parsed {
            Ok(parsed) if run.ok_exit => {
                let eval_blob = match run.blob {
                    Some(b) => b,
                    None => ferret_tools::view::store_text(&self.blobs, b"{}\n")
                        .map_err(|e| format!("Cannot store evaluation blob: {e}"))?
                        .0,
                };
                let bundle_bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
                let bundle_blob = self
                    .blobs
                    .put_bytes(&bundle_bytes)
                    .map_err(|e| format!("Cannot store variant bundle: {e}"))?
                    .id;
                Ok(EvalSubmitOutcome::Scored {
                    score: parsed.score,
                    passed: parsed.passed,
                    metrics: parsed.metrics,
                    bundle_blob,
                    diff_blob,
                    eval_blob,
                    tail: run.tail,
                    duration_note: run.duration_note,
                })
            }
            Err(reason) => Ok(EvalSubmitOutcome::Failed {
                exit_code: run.exit_code,
                reason,
                eval_blob: run.blob,
                tail: run.tail,
                duration_note: run.duration_note,
            }),
            Ok(_) => Ok(EvalSubmitOutcome::Failed {
                exit_code: run.exit_code,
                reason: "non-zero exit code".into(),
                eval_blob: run.blob,
                tail: run.tail,
                duration_note: run.duration_note,
            }),
        }
    }

    pub(super) async fn autoresearch_inspect_variant_impl(
        self: &Arc<Self>,
        session: &SessionId,
        variant_id: &str,
        path: Option<&str>,
    ) -> Result<String, String> {
        let (mission, _) = self.mission_and_meta(session)?;
        let (ar, policy) = self.load_autoresearch_state(&mission)?;
        let Some(v) = ar.variant(variant_id).cloned() else {
            let known: Vec<&str> = ar.variants.iter().map(|x| x.id.as_str()).collect();
            return Err(format!("Unknown variant `{variant_id}`. Known variants: {}.", known.join(", ")));
        };
        let bundle = self.load_variant_bundle(&ar, variant_id)?;
        let (seed_dir, _) = self.load_seed_files(&mission)?;

        if let Some(rel_raw) = path {
            let rel = rel_raw.trim().trim_start_matches("./");
            check_safe_rel_path(rel)?;
            if !policy.is_mutable(rel) {
                return Err(format!(
                    "Path `{rel}` is outside `mutable_globs` ({}); read frozen workspace files directly with `read`.",
                    policy.mutable_globs().join(", ")
                ));
            }
            return match bundle.files.get(rel) {
                Some(VariantFileOp::Delete) => Ok(format!("File `{rel}` was deleted in variant `{variant_id}`.")),
                Some(VariantFileOp::Write { blob, .. }) => {
                    let bytes = self.blobs.read_all(blob).map_err(|e| format!("Cannot read `{rel}`: {e}"))?;
                    Ok(String::from_utf8_lossy(&bytes).into_owned())
                }
                None => {
                    let full = seed_dir.join(rel);
                    if !full.is_file() {
                        return Err(format!("File `{rel}` does not exist in variant `{variant_id}`."));
                    }
                    std::fs::read_to_string(&full).map_err(|e| format!("Cannot read `{rel}`: {e}"))
                }
            };
        }

        let origin = v.island.map_or_else(|| "seed".to_string(), |i| format!("island-{i}"));
        let mut out = format!(
            "Variant `{}` ({origin})\n- train_score: `{}` (passed: {})\n- parents: `{}`\n- structural_change: `{}`\n- hypothesis: {}\n- summary: {}\n- eval_output: `out:{}`\n",
            v.id,
            v.train_score,
            v.train_passed,
            if v.parent_variants.is_empty() { "-".to_string() } else { v.parent_variants.join(", ") },
            v.structural_change,
            v.hypothesis,
            v.summary,
            &v.eval_blob.as_str()[..v.eval_blob.as_str().len().min(12)]
        );
        if let Some(h) = &v.holdout {
            out.push_str(&format!("- holdout_score: `{}` (passed: {})\n", h.score, h.passed));
        }
        if bundle.files.is_empty() {
            out.push_str("- files_changed_vs_v0: (none — seed state)\n");
        } else {
            out.push_str("- files_changed_vs_v0:\n");
            for (rel, op) in &bundle.files {
                let tag = match op {
                    VariantFileOp::Write { .. } => "M/A",
                    VariantFileOp::Delete => "D",
                };
                out.push_str(&format!("  {tag} {rel}\n"));
            }
        }
        if let Some(diff_id) = &v.diff_blob {
            if let Ok(bytes) = self.blobs.read_all(diff_id) {
                let diff_txt = String::from_utf8_lossy(&bytes);
                let cut_diff = texts::cut(&diff_txt, 8_000);
                out.push_str(&format!("\n--- diff against parent ---\n{cut_diff}\n"));
            }
        }
        Ok(out)
    }

    pub(super) async fn autoresearch_checkout_variant_impl(
        self: &Arc<Self>,
        session: &SessionId,
        variant_id: &str,
    ) -> Result<String, String> {
        self.check_open()?;
        let (mission, meta) = self.mission_and_meta(session)?;
        if meta.copy_of.is_none() {
            return Err("`variant_checkout` requires an isolated island working copy.".into());
        }
        let copy_dir = PathBuf::from(&meta.workspace);
        let n = self.materialize_variant_into_copy(&mission, &copy_dir, variant_id).await?;
        Ok(format!(
            "Checked out variant `{variant_id}` into your working copy ({n} file delta(s) relative to seed `v0` applied)."
        ))
    }

    pub(super) async fn autoresearch_holdout_or_adopt_impl(
        self: &Arc<Self>,
        session: &SessionId,
        ctx: &ToolCtx,
        variant_id: &str,
        run_holdout: bool,
        adopt: bool,
    ) -> Result<HoldoutAdoptReceipt, String> {
        self.check_open()?;
        let (mission, meta) = self.mission_and_meta(session)?;
        if meta.parent.is_some() {
            return Err("Only the root session can run held-out checks or adopt a winner.".into());
        }
        let (ar, policy) = self.load_autoresearch_state(&mission)?;
        let spec = ar.spec.as_ref().ok_or_else(|| "Autoresearch is not initialized.".to_string())?.clone();
        let bundle = self.load_variant_bundle(&ar, variant_id)?;
        let (seed_dir, seed_manifest) = self.load_seed_files(&mission)?;

        let mut receipt = HoldoutAdoptReceipt::default();

        if run_holdout {
            if let Some(holdout_cmd) = &spec.eval_holdout_cmd {
                let hrun = self
                    .run_clean_eval(
                        &mission,
                        &meta,
                        ctx,
                        &seed_dir,
                        &seed_manifest,
                        &bundle,
                        &policy,
                        holdout_cmd,
                        spec.eval_timeout_s,
                        "holdout",
                        variant_id,
                    )
                    .await?;
                if let (true, Ok(parsed), Some(eval_blob)) = (hrun.ok_exit, hrun.parsed, hrun.blob) {
                    receipt.holdout = Some(HoldoutRunResult {
                        score: parsed.score,
                        passed: parsed.passed,
                        metrics: parsed.metrics,
                        eval_blob,
                        tail: hrun.tail,
                    });
                }
            }
        }

        if adopt && variant_id != "v0" {
            let seq = EVAL_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let staging = self.paths.mission_copies(&mission).join(format!("adopt-{seq}"));
            let limits = workcopy::Limits {
                max_files: self.config.agents.copy_max_files,
                max_bytes: self.config.agents.copy_max_mb.saturating_mul(1024 * 1024),
            };
            let seed_owned = seed_dir.clone();
            let manifest_owned = seed_manifest.clone();
            let bundle_owned = bundle.clone();
            let policy_owned = policy.clone();
            let blobs = self.blobs.clone();
            let root_ws = std::fs::canonicalize(&meta.workspace)
                .map_err(|e| format!("Cannot resolve root workspace {}: {e}", meta.workspace))?;
            let sb = ctx.sandbox.clone();
            let staging_clone = staging.clone();

            let adopted_count = tokio::task::spawn_blocking(move || -> Result<usize, String> {
                if let Some(parent) = staging_clone.parent() {
                    ensure_private_dir(parent).map_err(|e| format!("Cannot create staging parent: {e}"))?;
                }
                let _ = std::fs::remove_dir_all(&staging_clone);
                let made_staging = workcopy::make(&seed_owned, &staging_clone, &limits, &|_| Ok(()))?;
                let mut adopt_files = BTreeMap::new();
                for (rel, staging_entry) in made_staging.manifest.files {
                    let merged = match (manifest_owned.files.get(&rel), staging_entry) {
                        (
                            Some(workcopy::Entry::File { source: orig_source, .. }),
                            workcopy::Entry::File { copy: staging_copy, .. },
                        ) => workcopy::Entry::File { source: *orig_source, copy: staging_copy },
                        (_, other) => other,
                    };
                    adopt_files.insert(rel, merged);
                }
                let adopt_manifest = workcopy::Manifest {
                    source: manifest_owned.source.clone(),
                    made_ms: made_staging.manifest.made_ms,
                    files: adopt_files,
                };
                materialize_variant_bundle(
                    &seed_owned,
                    &manifest_owned,
                    &staging_clone,
                    &bundle_owned,
                    &blobs,
                    &policy_owned,
                )?;
                let changes = workcopy::changes(&adopt_manifest, &staging_clone)?;
                let changed_n = changes.count();
                let res = workcopy::adopt(
                    &adopt_manifest,
                    &staging_clone,
                    &root_ws,
                    &|p| sb.check_write(p).map(|_| ()),
                    &|p| sb.check_read(p).map(|_| ()),
                );
                let _ = std::fs::remove_dir_all(&staging_clone);
                match res {
                    Ok(adopted_changes) => Ok(adopted_changes.count().max(changed_n)),
                    Err(workcopy::AdoptError::Conflicts(cs)) => {
                        let paths: Vec<String> = cs.into_iter().take(10).map(|(p, why)| format!("{p} ({why})")).collect();
                        Err(format!("Workspace adoption had conflicts: {}", paths.join(", ")))
                    }
                    Err(workcopy::AdoptError::Refused(rs)) => {
                        let paths: Vec<String> = rs.into_iter().take(10).map(|(p, why)| format!("{p} ({why})")).collect();
                        Err(format!("Workspace adoption refused paths: {}", paths.join(", ")))
                    }
                    Err(workcopy::AdoptError::Io { message, .. }) => Err(format!("Workspace adoption failed: {message}")),
                }
            })
            .await
            .map_err(|e| format!("Adoption worker failed: {e}"))??;

            receipt.adopted_files = adopted_count;

            // Run one final verification check in the root workspace so the operator's workspace is attested!
            let mut verify_args = Map::new();
            verify_args.insert("command".into(), json!(spec.eval_train_cmd));
            verify_args.insert("timeout_s".into(), json!(spec.eval_timeout_s));
            let mut verify_ctx = ctx.clone();
            let mut env_map = (*ctx.env).clone();
            env_map.insert("FERRET_EVAL_SPLIT".into(), "train".into());
            env_map.insert("FERRET_VARIANT_ID".into(), variant_id.to_string());
            verify_ctx.env = Arc::new(env_map);
            let out = ferret_tools::bash::Bash.run(&verify_ctx, &verify_args).await;
            if let Body::Raw(bytes) = &out.body {
                if let Ok((b, norm)) = ferret_tools::view::store_text(&self.blobs, bytes) {
                    self.st().extra_outputs.insert((mission, b.id.clone()));
                    receipt.adopted_verify_tail = format_tail(&norm.text);
                    receipt.adopted_verify_blob = Some(b);
                }
            }
        }

        Ok(receipt)
    }
}
