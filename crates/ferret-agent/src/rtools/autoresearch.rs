//! Runtime tools for the Autoresearch topology:
//! - `autoresearch_init` (`BootstrapGate`: Phase-0 environment + seed baseline verification)
//! - `autoresearch_run` (Rust-orchestrated 4-island asynchronous evolution loop)
//! - `eval_submit` (clean-room candidate scoring + automatic episode settlement)
//! - `variant_inspect` (read variant metadata, diffs, and files from `BlobStore`)
//! - `variant_checkout` (materialize an allowed variant into an island's working copy)

use super::{Delivery, Effect, Shared, SpawnReq, Workspace};
use crate::autoresearch::{GlobPolicy, IslandEpisodeMeta, MAX_EVAL_CRASH_RETRIES};
use async_trait::async_trait;
use ferret_core::autoresearch_state::{
    AutoresearchOp, AutoresearchSpec, FiniteF64, MetricDirection, PlannedEpisode, MAX_EVAL_TIMEOUT_S,
    MAX_EXPERIMENTS_CAP, MAX_ISLANDS,
};
use ferret_core::blob::BlobRef;
use ferret_core::event::{Brief, Budget, ChildOutcome, SpawnMode, ToolClass, ToolSpec, META_ALSO_STORED};
use ferret_core::ledger::LedgerOp;
use ferret_core::tagsafe::quote_lines;
use ferret_core::{BlobId, SessionId};
use ferret_tools::params::{opt, req, spec};
use ferret_tools::{Body, Tool, ToolCtx, ToolOutput};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::task::JoinSet;

pub struct AutoresearchInit(pub Arc<Shared>);
pub struct AutoresearchRun(pub Arc<Shared>);
pub struct EvalSubmit(pub Arc<Shared>);
pub struct VariantInspect(pub Arc<Shared>);
pub struct VariantCheckout(pub Arc<Shared>);

/// Receipt returned by `Orchestrator::autoresearch_bootstrap`.
#[derive(Clone, Debug)]
pub struct BootstrapReceipt {
    pub seed_score: FiniteF64,
    pub seed_passed: bool,
    pub seed_metrics: BTreeMap<String, FiniteF64>,
    pub seed_bundle_blob: BlobId,
    pub seed_eval_blob: BlobRef,
    pub eval_tail: String,
    pub duration_note: String,
}

/// Request passed to `Orchestrator::autoresearch_eval_candidate`.
#[derive(Clone, Debug)]
pub struct EvalSubmitReq {
    pub parent_variants: Vec<String>,
    pub hypothesis: String,
    pub summary: String,
    pub structural_change: bool,
}

/// Result of running a clean-room candidate evaluation in the daemon.
#[derive(Clone, Debug)]
pub enum EvalSubmitOutcome {
    Scored {
        score: FiniteF64,
        passed: bool,
        metrics: BTreeMap<String, FiniteF64>,
        bundle_blob: BlobId,
        diff_blob: Option<BlobRef>,
        eval_blob: BlobRef,
        tail: String,
        duration_note: String,
    },
    Failed {
        exit_code: Option<i64>,
        reason: String,
        eval_blob: Option<BlobRef>,
        tail: String,
        duration_note: String,
    },
}

#[derive(Clone, Debug)]
pub struct HoldoutRunResult {
    pub score: FiniteF64,
    pub passed: bool,
    pub metrics: BTreeMap<String, FiniteF64>,
    pub eval_blob: BlobRef,
    pub tail: String,
}

#[derive(Clone, Debug, Default)]
pub struct HoldoutAdoptReceipt {
    pub holdout: Option<HoldoutRunResult>,
    pub adopted_files: usize,
    pub adopted_verify_blob: Option<BlobRef>,
    pub adopted_verify_tail: String,
}

fn str_list(args: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(val) = args.get(key) else { return Ok(None) };
    if val.is_null() {
        return Ok(None);
    }
    let Some(arr) = val.as_array() else {
        return Err(format!("`{key}` must be an array of strings."));
    };
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(format!("`{key}[{i}]` must be a string."));
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(format!("`{key}[{i}]` cannot be empty."));
        }
        out.push(trimmed.to_string());
    }
    Ok(Some(out))
}

fn format_metrics_inline(metrics: &BTreeMap<String, FiniteF64>) -> String {
    if metrics.is_empty() {
        return String::new();
    }
    let kv: Vec<String> = metrics.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!(" [{}]", kv.join(", "))
}

#[async_trait]
impl Tool for AutoresearchInit {
    fn spec(&self) -> ToolSpec {
        spec(
            "autoresearch_init",
            "Initialize and mechanically verify the Phase-0 autoresearch infrastructure (`BootstrapGate`). Freezes the workspace snapshot, validates `mutable_globs` vs `frozen_globs`, executes `eval_train_cmd` in a clean copy to record seed baseline `v0`, and registers the distinct island directional priors.",
            ToolClass::Exec,
            &[
                req(
                    "eval_train_cmd",
                    "string",
                    "Shell command run from the workspace root that evaluates the current candidate and prints a JSON object containing numeric `\"score\"` (and optional `\"passed\": bool`, `\"metrics\": {...}`) as its last JSON line or writes it to `$FERRET_EVAL_JSON`.",
                ),
                req(
                    "mutable_globs",
                    "array",
                    "Non-empty array of relative file paths or globs that island researchers may add, edit, or delete (e.g. `[\"methods/**\"]`).",
                )
                .items("string"),
                req(
                    "island_priors",
                    "array",
                    "Distinct research directions/structural priors, one per island (typically 4).",
                )
                .items("string"),
                opt("direction", "string", "Whether to `minimize` (default) or `maximize` the primary `score`.")
                    .one_of(&["minimize", "maximize"])
                    .default(json!("minimize")),
                opt("target_score", "number", "Optional early-stopping score threshold."),
                opt(
                    "stop_on_pass",
                    "boolean",
                    "Stop the loop early as soon as a non-seed experiment emits `\"passed\": true`.",
                )
                .default(json!(false)),
                opt(
                    "eval_holdout_cmd",
                    "string",
                    "Optional held-out evaluation command run periodically on record-breakers and on the final winner to detect overfitting.",
                ),
                opt(
                    "frozen_globs",
                    "array",
                    "Additional relative paths/globs to write-protect inside researcher sandboxes (`.ferret-autoresearch/**` is always frozen).",
                )
                .items("string"),
                opt("eval_timeout_s", "integer", "Timeout in seconds per evaluation run (default 300, max 3600).")
                    .min(1)
                    .max(MAX_EVAL_TIMEOUT_S as i64)
                    .default(json!(300)),
                opt("max_experiments", "integer", "Total experiment budget across all islands.")
                    .min(1)
                    .max(MAX_EXPERIMENTS_CAP as i64),
                opt("epoch_len", "integer", "Episodes per island before cross-island recombination unlocks.")
                    .min(1),
                opt("patience", "integer", "Non-improving episodes on an island before forcing structural basin escape.")
                    .min(1),
                opt("summary", "string", "Short description of the seed baseline `v0`."),
            ],
        )
    }

    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let shared = &*self.0;
        if shared.is_child() {
            return ToolOutput::error("Only the root bootstrap session may call `autoresearch_init`.");
        }
        let ledger = match shared.ledger() {
            Ok(l) => l,
            Err(e) => return ToolOutput::error(e),
        };
        if ledger.autoresearch.spec.is_some() {
            return ToolOutput::error(
                "Autoresearch infrastructure is already initialized (`v0` is recorded). Call `autoresearch_run` to launch or resume the island loop.",
            );
        }

        let Some(eval_train_cmd) = args.get("eval_train_cmd").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
            return ToolOutput::error("`eval_train_cmd` is required and cannot be empty.");
        };
        let eval_holdout_cmd = args
            .get("eval_holdout_cmd")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mutable_globs = match str_list(args, "mutable_globs") {
            Ok(Some(v)) if !v.is_empty() => v,
            Ok(_) => return ToolOutput::error("`mutable_globs` must contain at least one relative path or glob."),
            Err(e) => return ToolOutput::error(e),
        };
        let frozen_globs = match str_list(args, "frozen_globs") {
            Ok(Some(v)) => v,
            Ok(None) => Vec::new(),
            Err(e) => return ToolOutput::error(e),
        };
        let policy = match GlobPolicy::compile(&mutable_globs, &frozen_globs) {
            Ok(p) => p,
            Err(e) => return ToolOutput::error(e),
        };

        let island_priors = match str_list(args, "island_priors") {
            Ok(Some(v)) if !v.is_empty() && v.len() <= MAX_ISLANDS => v,
            Ok(_) => {
                return ToolOutput::error(format!(
                    "`island_priors` must contain between 1 and {MAX_ISLANDS} distinct research directions."
                ));
            }
            Err(e) => return ToolOutput::error(e),
        };

        let direction = match args.get("direction").and_then(Value::as_str).unwrap_or("minimize") {
            "minimize" => MetricDirection::Minimize,
            "maximize" => MetricDirection::Maximize,
            other => return ToolOutput::error(format!("`direction` must be `minimize` or `maximize`; got `{other}`.")),
        };

        let target_score = match args.get("target_score") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_f64().ok_or_else(|| "`target_score` must be a finite number.".to_string()).and_then(FiniteF64::new) {
                Ok(f) => Some(f),
                Err(e) => return ToolOutput::error(e),
            },
        };
        let stop_on_pass = args.get("stop_on_pass").and_then(Value::as_bool).unwrap_or(false);
        let eval_timeout_s = args
            .get("eval_timeout_s")
            .and_then(Value::as_u64)
            .unwrap_or(300)
            .clamp(1, MAX_EVAL_TIMEOUT_S);

        let pack_ar = shared.role.autoresearch.as_ref();
        let max_experiments = args
            .get("max_experiments")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_else(|| pack_ar.map_or(32, |c| c.default_max_experiments))
            .clamp(1, MAX_EXPERIMENTS_CAP);
        let epoch_len = args
            .get("epoch_len")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_else(|| pack_ar.map_or(3, |c| c.epoch_len))
            .max(1);
        let patience = args
            .get("patience")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_else(|| pack_ar.map_or(4, |c| c.patience))
            .max(1);
        let summary = args
            .get("summary")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Seed baseline v0")
            .to_string();

        let spec = AutoresearchSpec {
            eval_train_cmd: eval_train_cmd.to_string(),
            eval_holdout_cmd,
            direction,
            target_score,
            stop_on_pass,
            mutable_globs: policy.mutable_globs().to_vec(),
            frozen_globs: policy.frozen_globs().to_vec(),
            island_priors,
            eval_timeout_s,
            max_experiments,
            epoch_len,
            patience,
        };

        // Pre-validate against pure ledger rules before running the seed evaluation.
        let dummy_op = AutoresearchOp::Init {
            spec: spec.clone(),
            seed_score: FiniteF64::default(),
            seed_passed: false,
            seed_metrics: BTreeMap::new(),
            seed_bundle_blob: BlobId::from("0".repeat(64)),
            seed_eval_blob: BlobId::from("0".repeat(64)),
            summary: summary.clone(),
        };
        if let Err(e) = ledger.autoresearch.validate(&dummy_op) {
            return ToolOutput::error(e);
        }

        let receipt = match shared.orch.autoresearch_bootstrap(&shared.session, ctx, spec.clone(), summary.clone()).await {
            Ok(r) => r,
            Err(e) => return ToolOutput::error(e),
        };

        let init_op = AutoresearchOp::Init {
            spec: spec.clone(),
            seed_score: receipt.seed_score,
            seed_passed: receipt.seed_passed,
            seed_metrics: receipt.seed_metrics.clone(),
            seed_bundle_blob: receipt.seed_bundle_blob.clone(),
            seed_eval_blob: receipt.seed_eval_blob.id.clone(),
            summary: summary.clone(),
        };
        if let Err(e) = shared.ledger_append(false, LedgerOp::Autoresearch(init_op)) {
            return ToolOutput::error(e);
        }

        let mut body = String::new();
        body.push_str("BootstrapGate PASSED: workspace snapshot frozen and seed baseline `v0` verified in a clean room.\n");
        body.push_str(&format!(
            "seed_variant: v0\nseed_score: {}{} (passed: {})\ndirection: {}\nislands: {}\nmax_experiments: {}\nepoch_len: {} | patience: {}\nmutable_globs: {}\nseed_eval_output: {}\n",
            receipt.seed_score,
            format_metrics_inline(&receipt.seed_metrics),
            receipt.seed_passed,
            spec.direction.as_str(),
            spec.island_priors.len(),
            spec.max_experiments,
            spec.epoch_len,
            spec.patience,
            spec.mutable_globs.join(", "),
            receipt.seed_eval_blob.handle()
        ));
        if !receipt.eval_tail.is_empty() {
            body.push_str("\nSeed evaluation tail:\n");
            body.push_str(&receipt.eval_tail);
        }
        body.push_str("\nNext step: call `autoresearch_run` to launch the autonomous island loop.");

        let mut out = ToolOutput::ok(
            format!("v0 initialized: score {} ({})", receipt.seed_score, receipt.duration_note),
            Body::Raw(body.into_bytes()),
        );
        out = out.with_meta(META_ALSO_STORED, json!([receipt.seed_eval_blob.id.as_str()]));
        out
    }
}

fn build_episode_brief(ar: &ferret_core::autoresearch_state::AutoresearchState, planned: &PlannedEpisode) -> Brief {
    let spec = ar.spec.as_ref().expect("initialized");
    let prior = ar
        .islands
        .get(planned.island as usize)
        .map(|i| i.prior.as_str())
        .unwrap_or("general optimization");
    let question = format!(
        "Island {} episode {} ({}): design, probe, and submit a stronger variant starting from `{}`.",
        planned.island,
        planned.episode_index,
        planned.mode.label(),
        planned.base_variant
    );
    let hypothesis = Some(format!("Island directional prior: {prior}"));
    let scope = Some(format!(
        "Edit only files matching `mutable_globs` ({}). You may run fast smoke probes in `$TMPDIR` with `bash` before your official `eval_submit`.",
        spec.mutable_globs.join(", ")
    ));
    let do_not = Some(
        "Do not modify frozen benchmark files or configs, do not hardcode evaluation inputs or search over random seeds to game train loss, and do not leave edits outside `mutable_globs`."
            .to_string(),
    );
    let returns = Some(
        "Call `eval_submit` once your candidate is ready with `hypothesis`, `summary`, `parents`, and `structural_change`."
            .to_string(),
    );
    let stop_when = Some(
        "Your episode ends automatically as soon as `eval_submit` records a valid scored run."
            .to_string(),
    );
    let context = Some(ar.render_island_context(planned, 10, 8));
    Brief {
        question,
        hypothesis,
        scope,
        do_not,
        returns,
        stop_when,
        context,
    }
}

fn outcome_label(o: ChildOutcome) -> &'static str {
    match o {
        ChildOutcome::Returned => "returned without eval_submit",
        ChildOutcome::Blocked => "blocked",
        ChildOutcome::BudgetExhausted => "budget_exhausted",
        ChildOutcome::Stopped => "stopped",
        ChildOutcome::Failed => "failed",
    }
}

#[async_trait]
impl Tool for AutoresearchRun {
    fn spec(&self) -> ToolSpec {
        spec(
            "autoresearch_run",
            "Run (or resume) the Rust-orchestrated multi-island autoresearch loop initialized by `autoresearch_init`. Concurrently schedules island episodes in isolated working copies, enforces epoch recombination and patience basin-escapes, runs held-out generalization checks, and optionally adopts the winning variant into the workspace.",
            ToolClass::Exec,
            &[
                opt(
                    "max_experiments",
                    "integer",
                    "Optional cap on total experiments (`v1..vN`) to reach in this run (defaults to `spec.max_experiments`).",
                )
                .min(1)
                .max(MAX_EXPERIMENTS_CAP as i64),
                opt(
                    "episode_max_steps",
                    "integer",
                    "Step budget per single island episode (defaults to pack `episode_max_steps` or 25).",
                )
                .min(3)
                .max(200),
                opt(
                    "adopt_winner",
                    "boolean",
                    "Adopt the top variant into the root workspace and run a final verification check when the loop finishes (default true).",
                )
                .default(json!(true)),
            ],
        )
    }

    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let shared = &*self.0;
        if shared.is_child() {
            return ToolOutput::error("Only the root bootstrap session may call `autoresearch_run`.");
        }

        let initial_state = match shared.ledger() {
            Ok(s) => s,
            Err(e) => return ToolOutput::error(e),
        };
        let Some(spec) = initial_state.autoresearch.spec.clone() else {
            return ToolOutput::error(
                "Autoresearch is not initialized yet. Set up the benchmark and seed baseline, then call `autoresearch_init` first.",
            );
        };

        let pack_ar = shared.role.autoresearch.as_ref();
        let researcher_role = pack_ar
            .map(|c| c.researcher_role.clone())
            .or_else(|| shared.role.may_spawn.first().cloned())
            .unwrap_or_else(|| "researcher".to_string());
        if !shared.role.may_spawn.iter().any(|r| r == &researcher_role) {
            return ToolOutput::error(format!(
                "This role cannot spawn researcher role `{researcher_role}` (`may_spawn`: {}).",
                shared.role.may_spawn.join(", ")
            ));
        }

        let target_total = args
            .get("max_experiments")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .map(|n| n.min(spec.max_experiments))
            .unwrap_or(spec.max_experiments);
        let episode_max_steps = args
            .get("episode_max_steps")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| pack_ar.map_or(25, |c| c.episode_max_steps))
            .max(1);
        let adopt_winner = args.get("adopt_winner").and_then(Value::as_bool).unwrap_or(true);

        let num_islands = spec.island_priors.len() as u32;
        let max_children = shared.agents.max_children.max(1);
        let running_already = shared.orch.children(&shared.session).await.iter().filter(|c| c.running).count() as u32;
        let concurrency = max_children.saturating_sub(running_already).min(num_islands);
        if concurrency == 0 {
            return ToolOutput::error(
                "All child agent slots are currently occupied by background agents. Stop or wait for them before calling `autoresearch_run`.",
            );
        }

        let mut stored_ids: Vec<String> = Vec::new();
        let mut active_islands: JoinSet<(u32, PlannedEpisode, Result<(SessionId, super::Settlement), String>)> =
            JoinSet::new();
        let mut next_rr_island: u32 = 0;
        let mut in_flight: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        // Safety cap on consecutive missed episodes across all islands so broken models cannot spin forever.
        let max_missed_total = target_total.saturating_mul(2).max(num_islands * 3);
        let mut missed_this_call: u32 = 0;

        let launch_slot = |island: u32,
                           planned: PlannedEpisode,
                           shared: Arc<Shared>,
                           ctx: ToolCtx,
                           role: String,
                           steps: u32,
                           brief: Brief| async move {
            let ep_meta = IslandEpisodeMeta {
                island: planned.island,
                episode_index: planned.episode_index,
                base_variant: planned.base_variant.clone(),
                mode: planned.mode.clone(),
                allow_cross_island_checkout: planned.allow_cross_island_checkout,
            };
            let title = crate::texts::cut(
                &format!("island-{island} ep{}: {}", planned.episode_index, planned.mode.label()),
                80,
            );
            let make_req = |mode: SpawnMode| SpawnReq {
                role: role.clone(),
                mode,
                brief: brief.clone(),
                budget: Budget { max_steps: Some(steps), max_minutes: Some(shared.agents.child_max_minutes) },
                call_id: ctx.call_id.clone(),
                title: title.clone(),
                awaited: true,
                harness: false,
                prerequisite: None,
                workspace: Workspace::Copy,
                verifying_finding: None,
            };
            // Prefer `SpawnMode::Fork` so same-profile islands share Phase 0's exact cached prefix;
            // fall back cleanly to `SpawnMode::Fresh` when `alloy_models` or `role_models` selects a
            // different profile or toolset.
            let res = async {
                let child_id = match shared
                    .orch
                    .spawn_island(&shared.session, make_req(SpawnMode::Fork), ep_meta.clone())
                    .await
                {
                    Ok(id) => id,
                    Err(_) => shared.orch.spawn_island(&shared.session, make_req(SpawnMode::Fresh), ep_meta).await?,
                };
                let settlement = shared.orch.join(&shared.session, &child_id, &ctx.cancel).await?;
                Ok((child_id, settlement))
            }
            .await;
            (island, planned, res)
        };

        let mut stop_reason: Option<String> = None;

        loop {
            if ctx.cancel.is_cancelled() {
                break;
            }
            let state = match shared.ledger() {
                Ok(s) => s,
                Err(e) => {
                    stop_reason = Some(format!("ledger error: {e}"));
                    break;
                }
            };
            if let Some(reason) = state.autoresearch.should_stop() {
                stop_reason = Some(reason);
                break;
            }
            if state.autoresearch.experiments_completed() >= target_total {
                stop_reason = Some(format!("reached requested budget of {target_total} experiments"));
                break;
            }
            if missed_this_call >= max_missed_total {
                stop_reason = Some(format!(
                    "stopped after {missed_this_call} episodes ended without a valid scored submission"
                ));
                break;
            }

            // Fill available island slots round-robin across `0..num_islands`.
            while (active_islands.len() as u32) < concurrency && (in_flight.len() as u32) < num_islands {
                let mut picked = None;
                for _ in 0..num_islands {
                    let cand = next_rr_island % num_islands;
                    next_rr_island = next_rr_island.wrapping_add(1);
                    if !in_flight.contains(&cand) {
                        picked = Some(cand);
                        break;
                    }
                }
                let Some(island) = picked else { break };
                let Some(planned) = state.autoresearch.plan_next_episode(island) else { break };
                let brief = build_episode_brief(&state.autoresearch, &planned);
                in_flight.insert(island);
                active_islands.spawn(launch_slot(
                    island,
                    planned.clone(),
                    self.0.clone(),
                    ctx.clone(),
                    researcher_role.clone(),
                    episode_max_steps,
                    brief,
                ));
            }

            let Some(joined) = active_islands.join_next().await else {
                break;
            };
            let Ok((island, planned, outcome)) = joined else {
                continue;
            };
            in_flight.remove(&island);

            if ctx.cancel.is_cancelled() {
                break;
            }

            match outcome {
                Ok((child_id, settlement)) => {
                    if let Some(full) = &settlement.full {
                        stored_ids.push(full.id.as_str().to_string());
                    }
                    let latest = match shared.ledger() {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let recorded_variant = latest
                        .autoresearch
                        .variants
                        .iter()
                        .find(|v| v.session == child_id)
                        .cloned();

                    if let Some(v) = recorded_variant {
                        stored_ids.push(v.eval_blob.as_str().to_string());
                        if let Some(d) = &v.diff_blob {
                            stored_ids.push(d.as_str().to_string());
                        }
                        // Periodic holdout check whenever a new #1 train record is set!
                        let is_global_best = latest
                            .autoresearch
                            .best_train_variant()
                            .is_some_and(|best| best.id == v.id);
                        if is_global_best && spec.eval_holdout_cmd.is_some() && v.holdout.is_none() {
                            if let Ok(hr) = shared
                                .orch
                                .autoresearch_holdout_or_adopt(&shared.session, ctx, &v.id, true, false)
                                .await
                            {
                                if let Some(h) = hr.holdout {
                                    stored_ids.push(h.eval_blob.id.as_str().to_string());
                                    let _ = shared.ledger_append(
                                        false,
                                        LedgerOp::Autoresearch(AutoresearchOp::HoldoutRecord {
                                            variant_id: v.id.clone(),
                                            score: h.score,
                                            passed: h.passed,
                                            metrics: h.metrics,
                                            eval_blob: h.eval_blob.id,
                                        }),
                                    );
                                }
                            }
                        }
                    } else {
                        missed_this_call = missed_this_call.saturating_add(1);
                        let first_line = settlement
                            .report
                            .lines()
                            .find(|l| !l.trim().is_empty())
                            .unwrap_or("episode ended without calling eval_submit");
                        let _ = shared.ledger_append(
                            false,
                            LedgerOp::Autoresearch(AutoresearchOp::EpisodeMissed {
                                island,
                                mode: planned.mode,
                                reason: outcome_label(settlement.outcome).to_string(),
                                note: crate::texts::cut(first_line, 180),
                            }),
                        );
                    }
                }
                Err(err_text) => {
                    if ctx.cancel.is_cancelled() {
                        break;
                    }
                    missed_this_call = missed_this_call.saturating_add(1);
                    let _ = shared.ledger_append(
                        false,
                        LedgerOp::Autoresearch(AutoresearchOp::EpisodeMissed {
                            island,
                            mode: planned.mode,
                            reason: "spawn_or_join_error".to_string(),
                            note: crate::texts::cut(&err_text, 180),
                        }),
                    );
                }
            }
        }

        // Stop any remaining in-flight island children cleanly once the stopping criterion or cancel fired.
        active_islands.abort_all();
        shared.orch.stop_children(&shared.session).await;

        if ctx.cancel.is_cancelled() {
            let done = shared.ledger().map(|s| s.autoresearch.experiments_completed()).unwrap_or(0);
            let mut out = ToolOutput::error(format!(
                "Autoresearch loop interrupted; running islands were stopped cleanly ({done} scored experiment(s) preserved in the mission ledger and resumable via `autoresearch_run`)."
            ));
            if !stored_ids.is_empty() {
                out = out.with_meta(META_ALSO_STORED, json!(stored_ids));
            }
            return out;
        }

        // Evaluate top-3 train variants on `eval_holdout_cmd` if configured and not yet evaluated.
        if spec.eval_holdout_cmd.is_some() {
            if let Ok(pre_holdout) = shared.ledger() {
                let top_ids: Vec<String> = pre_holdout
                    .autoresearch
                    .leaderboard()
                    .into_iter()
                    .take(3)
                    .filter(|v| v.holdout.is_none())
                    .map(|v| v.id.clone())
                    .collect();
                for vid in top_ids {
                    if ctx.cancel.is_cancelled() {
                        break;
                    }
                    if let Ok(hr) = shared.orch.autoresearch_holdout_or_adopt(&shared.session, ctx, &vid, true, false).await {
                        if let Some(h) = hr.holdout {
                            stored_ids.push(h.eval_blob.id.as_str().to_string());
                            let _ = shared.ledger_append(
                                false,
                                LedgerOp::Autoresearch(AutoresearchOp::HoldoutRecord {
                                    variant_id: vid,
                                    score: h.score,
                                    passed: h.passed,
                                    metrics: h.metrics,
                                    eval_blob: h.eval_blob.id,
                                }),
                            );
                        }
                    }
                }
            }
        }

        let mut final_state = match shared.ledger() {
            Ok(s) => s,
            Err(e) => return ToolOutput::error(e),
        };

        let mut adoption_note = String::new();
        if let Some(winner) = final_state.autoresearch.best_variant().cloned() {
            for v in &final_state.autoresearch.variants {
                stored_ids.push(v.eval_blob.as_str().to_string());
                if let Some(d) = &v.diff_blob {
                    stored_ids.push(d.as_str().to_string());
                }
                if let Some(h) = &v.holdout {
                    stored_ids.push(h.eval_blob.as_str().to_string());
                }
            }
            if adopt_winner && winner.id != "v0" && final_state.autoresearch.adopted_winner.as_deref() != Some(winner.id.as_str()) {
                match shared
                    .orch
                    .autoresearch_holdout_or_adopt(&shared.session, ctx, &winner.id, false, true)
                    .await
                {
                    Ok(ar_adopt) => {
                        let verify_id = ar_adopt.adopted_verify_blob.as_ref().map(|b| b.id.clone());
                        if let Some(vb) = &ar_adopt.adopted_verify_blob {
                            stored_ids.push(vb.id.as_str().to_string());
                        }
                        if let Ok((_, updated)) = shared.ledger_append(
                            false,
                            LedgerOp::Autoresearch(AutoresearchOp::WinnerAdopt {
                                variant_id: winner.id.clone(),
                                eval_blob: verify_id,
                            }),
                        ) {
                            final_state = updated;
                        }
                        adoption_note = format!(
                            "\n===== workspace adoption & root verification =====\nadopted_variant: {}\nfiles_written_or_removed: {}\nworkspace_verify_output: {}\n{}",
                            winner.id,
                            ar_adopt.adopted_files,
                            ar_adopt
                                .adopted_verify_blob
                                .as_ref()
                                .map_or_else(|| "none".to_string(), BlobRef::handle),
                            ar_adopt.adopted_verify_tail
                        );
                    }
                    Err(e) => {
                        adoption_note = format!("\n===== workspace adoption failed =====\n{e}\n");
                    }
                }
            }
        }

        stored_ids.sort();
        stored_ids.dedup();

        let ar = &final_state.autoresearch;
        let seed = ar.seed_variant();
        let best = ar.best_variant();
        let seed_score = seed.map(|v| v.train_score).unwrap_or_default();
        let best_id = best.map_or("v0", |v| v.id.as_str());
        let best_score = best.map(|v| v.train_score).unwrap_or(seed_score);

        let mut report = String::new();
        report.push_str("===== autoresearch summary =====\n");
        report.push_str(&format!(
            "stop_reason: {}\nexperiments_completed: {} / {}\ndirection: {}\nseed_v0_score: {}\nbest_variant: {}\nbest_train_score: {} ({})\n",
            stop_reason.as_deref().unwrap_or("completed"),
            ar.experiments_completed(),
            spec.max_experiments,
            spec.direction.as_str(),
            seed_score,
            best_id,
            best_score,
            spec.direction.format_delta(best_score, seed_score),
        ));
        if let Some(h) = best.and_then(|v| v.holdout.as_ref()) {
            report.push_str(&format!(
                "best_holdout_score: {} (passed: {}, output out:{})\n",
                h.score,
                h.passed,
                &h.eval_blob.as_str()[..h.eval_blob.as_str().len().min(12)]
            ));
        }

        report.push_str("\n===== top variants =====\n");
        for (idx, v) in ar.leaderboard().into_iter().take(10).enumerate() {
            let origin = v.island.map_or_else(|| "seed".to_string(), |i| format!("island-{i}"));
            let hold = v.holdout.as_ref().map_or_else(String::new, |h| format!(" | holdout={} (passed={})", h.score, h.passed));
            let diff_h = v
                .diff_blob
                .as_ref()
                .map_or_else(String::new, |d| format!(" | diff=out:{}", &d.as_str()[..d.as_str().len().min(12)]));
            report.push_str(&format!(
                "{}. {} [{}] train={} (passed={}){hold} parents=[{}] eval=out:{}{diff_h}\n   summary: {}\n",
                idx + 1,
                v.id,
                origin,
                v.train_score,
                v.train_passed,
                v.parent_variants.join(","),
                &v.eval_blob.as_str()[..v.eval_blob.as_str().len().min(12)],
                quote_lines(&v.summary).trim_start_matches("> ")
            ));
        }

        report.push_str("\n===== island summary =====\n");
        for isl in &ar.islands {
            report.push_str(&format!(
                "- island-{}: best={} ({}), experiments={}, missed={}, stagnation={}\n",
                isl.island, isl.best_variant, isl.best_score, isl.experiments_run, isl.episodes_missed, isl.stagnation
            ));
        }
        report.push_str(&adoption_note);

        let outcome_line = format!(
            "{} experiments run: best {}={} (seed v0={})",
            ar.experiments_completed(),
            best_id,
            best_score,
            seed_score
        );
        let mut out = ToolOutput::ok(outcome_line, Body::Raw(report.into_bytes()));
        if !stored_ids.is_empty() {
            out = out.with_meta(META_ALSO_STORED, json!(stored_ids));
        }
        out
    }
}

#[async_trait]
impl Tool for EvalSubmit {
    fn spec(&self) -> ToolSpec {
        spec(
            "eval_submit",
            "Evaluate your island's modified `mutable_globs` files in a clean daemon sandbox against the frozen benchmark. If the run crashes or fails validation, you can fix the bug and retry (up to 2 crash retries). Once a run succeeds with a valid score, the variant is sealed on the mission leaderboard and your episode concludes automatically.",
            ToolClass::Exec,
            &[
                req("hypothesis", "string", "Why this algorithmic or structural change should improve the objective."),
                req("summary", "string", "Concise 1-2 sentence description of the concrete mechanism implemented."),
                opt(
                    "parents",
                    "array",
                    "Parent variant IDs this implementation builds on (defaults to your episode's base variant; include both parents in RECOMBINE mode).",
                )
                .items("string"),
                opt(
                    "structural_change",
                    "boolean",
                    "True when changing algorithm structure/control-flow/mechanism; false for hyperparameter-only tuning. Required to be true in ESCAPE and RECOMBINE modes.",
                )
                .default(json!(true)),
            ],
        )
    }

    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let shared = &*self.0;
        let Some(ep) = shared.island_episode() else {
            return ToolOutput::error(
                "`eval_submit` is only available inside an island episode spawned by `autoresearch_run`.",
            );
        };

        let Some(hypothesis) = args.get("hypothesis").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
            return ToolOutput::error("`hypothesis` is required and cannot be empty.");
        };
        let Some(summary) = args.get("summary").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
            return ToolOutput::error("`summary` is required and cannot be empty.");
        };
        let structural_change = args.get("structural_change").and_then(Value::as_bool).unwrap_or(true);

        if ep.mode.requires_structural_change() && !structural_change {
            return ToolOutput::error(format!(
                "Episode mode is {}: hyperparameter-only tweaks (`structural_change: false`) are refused. Implement a structural or mechanism-level change and set `structural_change: true`.",
                ep.mode.label()
            ));
        }

        let mut parents = match str_list(args, "parents") {
            Ok(Some(v)) if !v.is_empty() => v,
            Ok(_) => vec![ep.base_variant.clone()],
            Err(e) => return ToolOutput::error(e),
        };
        if let ferret_core::autoresearch_state::EpochMode::Recombine { partner_variant } = &ep.mode {
            if !parents.iter().any(|p| p == partner_variant) {
                return ToolOutput::error(format!(
                    "Episode mode is RECOMBINE with `{partner_variant}`: inspect and incorporate `{partner_variant}`, and include `\"{partner_variant}\"` in `parents`."
                ));
            }
        }
        parents.dedup();

        let ledger = match shared.ledger() {
            Ok(l) => l,
            Err(e) => return ToolOutput::error(e),
        };
        for p in &parents {
            if ledger.autoresearch.variant(p).is_none() {
                return ToolOutput::error(format!("Unknown parent variant `{p}`."));
            }
        }

        let eval_req = EvalSubmitReq {
            parent_variants: parents.clone(),
            hypothesis: hypothesis.to_string(),
            summary: summary.to_string(),
            structural_change,
        };
        let eval_res = match shared.orch.autoresearch_eval_candidate(&shared.session, ctx, eval_req).await {
            Ok(r) => r,
            Err(e) => return ToolOutput::error(e),
        };

        match eval_res {
            EvalSubmitOutcome::Failed { exit_code, reason, eval_blob, tail, duration_note } => {
                let retries = shared.inc_eval_crash_retries();
                let mut stored = Vec::new();
                let handle_note = match &eval_blob {
                    Some(b) => {
                        stored.push(b.id.as_str().to_string());
                        format!(" (complete output {})", b.handle())
                    }
                    None => String::new(),
                };
                if retries <= MAX_EVAL_CRASH_RETRIES {
                    let left = MAX_EVAL_CRASH_RETRIES + 1 - retries;
                    let mut msg = format!(
                        "Candidate evaluation FAILED ({duration_note}, exit {:?}): {reason}{handle_note}\nFix the error in your working copy and call `eval_submit` again ({left} retry attempt(s) left in this episode).\n",
                        exit_code
                    );
                    if !tail.is_empty() {
                        msg.push_str("\nEvaluation output tail:\n");
                        msg.push_str(&tail);
                    }
                    let mut out = ToolOutput::error(msg);
                    if !stored.is_empty() {
                        out = out.with_meta(META_ALSO_STORED, json!(stored));
                    }
                    out
                } else {
                    let report = format!(
                        "Episode ended after {} failed evaluation attempts: {reason}{handle_note}",
                        retries
                    );
                    shared.set_effect(Effect::Settle(Delivery {
                        outcome: ChildOutcome::Failed,
                        report: report.clone(),
                        full: None,
                        payload: json!({ "eval_failed": true, "reason": reason }),
                    }));
                    let mut out = ToolOutput::error(report);
                    if !stored.is_empty() {
                        out = out.with_meta(META_ALSO_STORED, json!(stored));
                    }
                    out
                }
            }
            EvalSubmitOutcome::Scored {
                score,
                passed,
                metrics,
                bundle_blob,
                diff_blob,
                eval_blob,
                tail,
                duration_note,
            } => {
                let op = AutoresearchOp::ExperimentAdd {
                    island: ep.island,
                    parent_variants: parents.clone(),
                    mode: ep.mode.clone(),
                    hypothesis: hypothesis.to_string(),
                    summary: summary.to_string(),
                    structural_change,
                    score,
                    passed,
                    metrics: metrics.clone(),
                    bundle_blob,
                    diff_blob: diff_blob.as_ref().map(|d| d.id.clone()),
                    eval_blob: eval_blob.id.clone(),
                };
                let (_, updated) = match shared.ledger_append(false, LedgerOp::Autoresearch(op)) {
                    Ok(pair) => pair,
                    Err(e) => return ToolOutput::error(e),
                };
                let vid = updated
                    .autoresearch
                    .variants
                    .last()
                    .map(|v| v.id.clone())
                    .unwrap_or_else(|| "v?".to_string());
                let seed_score = updated
                    .autoresearch
                    .seed_variant()
                    .map(|v| v.train_score)
                    .unwrap_or(score);
                let delta = updated
                    .autoresearch
                    .spec
                    .as_ref()
                    .map(|s| s.direction.format_delta(score, seed_score))
                    .unwrap_or_default();

                let mut stored = vec![eval_blob.id.as_str().to_string()];
                if let Some(d) = &diff_blob {
                    stored.push(d.id.as_str().to_string());
                }

                let mut body = format!(
                    "Recorded variant `{vid}` on island-{}: score={}{} (passed={}) — {delta} vs seed `v0` ({duration_note})\neval_output: {}\n",
                    ep.island,
                    score,
                    format_metrics_inline(&metrics),
                    passed,
                    eval_blob.handle()
                );
                if let Some(d) = &diff_blob {
                    body.push_str(&format!("diff_output: {}\n", d.handle()));
                }
                if !tail.is_empty() {
                    body.push_str("\nEvaluation tail:\n");
                    body.push_str(&tail);
                }

                let settlement_report = format!(
                    "Variant {vid} (island-{} [{}], parents [{}]): score={score} ({delta}) — {summary}",
                    ep.island,
                    ep.mode.label(),
                    parents.join(",")
                );
                shared.set_effect(Effect::Settle(Delivery {
                    outcome: ChildOutcome::Returned,
                    report: settlement_report,
                    full: None,
                    payload: json!({
                        "variant_id": vid,
                        "island": ep.island,
                        "score": score.get(),
                        "passed": passed,
                    }),
                }));

                let mut out = ToolOutput::ok(
                    format!("{vid} scored {score} ({delta})"),
                    Body::Raw(body.into_bytes()),
                );
                out = out.with_meta(META_ALSO_STORED, json!(stored));
                out
            }
        }
    }
}

fn check_warmup_visibility(shared: &Shared, variant_id: &str) -> Result<(), String> {
    let Some(ep) = shared.island_episode() else {
        return Ok(());
    };
    if ep.allow_cross_island_checkout || variant_id == "v0" {
        return Ok(());
    }
    let state = shared.ledger()?;
    let Some(v) = state.autoresearch.variant(variant_id) else {
        return Err(format!("Unknown variant `{variant_id}`."));
    };
    if v.island.is_none() || v.island == Some(ep.island) {
        Ok(())
    } else {
        Err(format!(
            "Warm-up diversity gate: `{variant_id}` belongs to another island and cannot be inspected or checked out until your island finishes its initial warm-up epoch. Explore your own island prior first."
        ))
    }
}

#[async_trait]
impl Tool for VariantInspect {
    fn spec(&self) -> ToolSpec {
        spec(
            "variant_inspect",
            "Inspect a recorded autoresearch variant (`v0`, `v1`, …) or pass `variant: \"leaderboard\"` to view the current leaderboard. Optionally pass `path` to read a specific file from that variant.",
            ToolClass::Read,
            &[
                req("variant", "string", "Variant ID (e.g. `\"v0\"`, `\"v3\"`) or `\"leaderboard\"`."),
                opt("path", "string", "Optional relative file path within `mutable_globs` to read from that variant."),
            ],
        )
    }

    async fn run(&self, _ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let shared = &*self.0;
        let Some(variant) = args.get("variant").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
            return ToolOutput::error("`variant` is required (e.g. `\"v0\"` or `\"leaderboard\"`).");
        };
        let path = args.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());

        if variant.eq_ignore_ascii_case("leaderboard") {
            let state = match shared.ledger() {
                Ok(s) => s,
                Err(e) => return ToolOutput::error(e),
            };
            let Some(spec) = &state.autoresearch.spec else {
                return ToolOutput::error("Autoresearch is not initialized yet.");
            };
            let allow_cross = shared.island_episode().is_none_or(|ep| ep.allow_cross_island_checkout);
            let own_island = shared.island_episode().map(|ep| ep.island);
            let seed_score = state.autoresearch.seed_variant().map(|v| v.train_score).unwrap_or_default();
            let mut text = String::new();
            for (i, v) in state
                .autoresearch
                .leaderboard()
                .into_iter()
                .filter(|v| allow_cross || v.island.is_none() || v.island == own_island)
                .enumerate()
            {
                let origin = v.island.map_or_else(|| "seed".to_string(), |isl| format!("island-{isl}"));
                text.push_str(&format!(
                    "{}. {} [{}] train={} ({}) parents=[{}] — {}\n",
                    i + 1,
                    v.id,
                    origin,
                    v.train_score,
                    spec.direction.format_delta(v.train_score, seed_score),
                    v.parent_variants.join(","),
                    v.summary
                ));
            }
            return ToolOutput::ok("leaderboard", Body::Message(text));
        }

        if let Err(e) = check_warmup_visibility(shared, variant) {
            return ToolOutput::error(e);
        }
        match shared.orch.autoresearch_inspect_variant(&shared.session, variant, path).await {
            Ok(text) => ToolOutput::ok(format!("inspected {variant}"), Body::Message(text)),
            Err(e) => ToolOutput::error(e),
        }
    }
}

#[async_trait]
impl Tool for VariantCheckout {
    fn spec(&self) -> ToolSpec {
        spec(
            "variant_checkout",
            "Materialize all `mutable_globs` files of an existing variant (`v0`, `v1`, …) into your island's working copy, replacing uncommitted mutable edits.",
            ToolClass::Write,
            &[req("variant", "string", "Variant ID to check out into your working copy (e.g. `\"v0\"`, `\"v2\"`).")],
        )
    }

    async fn run(&self, _ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let shared = &*self.0;
        if shared.island_episode().is_none() {
            return ToolOutput::error("`variant_checkout` can only be used inside an island researcher's working copy.");
        }
        let Some(variant) = args.get("variant").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
            return ToolOutput::error("`variant` is required.");
        };
        if let Err(e) = check_warmup_visibility(shared, variant) {
            return ToolOutput::error(e);
        }
        match shared.orch.autoresearch_checkout_variant(&shared.session, variant).await {
            Ok(msg) => ToolOutput::ok(format!("checked out {variant}"), Body::Message(msg)),
            Err(e) => ToolOutput::error(e),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::testkit::rig_with;
    use crate::autoresearch::IslandEpisodeMeta;
    use crate::pack::Packs;
    use ferret_core::autoresearch_state::{AutoresearchOp, AutoresearchSpec, EpochMode, FiniteF64, MetricDirection};
    use ferret_core::config::AgentsCfg;
    use ferret_core::event::ToolStatus;
    use ferret_core::ledger::LedgerOp;
    use ferret_core::{BlobId, SessionId};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn researcher_rig() -> super::super::testkit::Rig {
        let packs = Packs::builtin().unwrap();
        let ar_pack = packs.get("autoresearch").unwrap();
        let role = ar_pack.roles.get("researcher").unwrap().clone();
        rig_with(role, true, true, AgentsCfg::default())
    }

    fn seed_ledger_with_two_islands(rig: &super::super::testkit::Rig) {
        let journal = rig.shared.journal.as_ref().unwrap();
        let spec = AutoresearchSpec {
            eval_train_cmd: "python3 eval.py".into(),
            eval_holdout_cmd: None,
            direction: MetricDirection::Minimize,
            target_score: None,
            stop_on_pass: false,
            mutable_globs: vec!["methods/**".into()],
            frozen_globs: vec!["eval.py".into()],
            island_priors: vec!["Prior A".into(), "Prior B".into()],
            eval_timeout_s: 60,
            max_experiments: 16,
            epoch_len: 2,
            patience: 2,
        };
        let b = BlobId::from("a".repeat(64));
        journal
            .append(
                &SessionId::from("s-lead"),
                false,
                LedgerOp::Autoresearch(AutoresearchOp::Init {
                    spec,
                    seed_score: FiniteF64::new(10.0).unwrap(),
                    seed_passed: false,
                    seed_metrics: BTreeMap::new(),
                    seed_bundle_blob: b.clone(),
                    seed_eval_blob: b.clone(),
                    summary: "seed".into(),
                }),
                &|_| Ok(()),
            )
            .unwrap();
        journal
            .append(
                &SessionId::from("s-isl0"),
                false,
                LedgerOp::Autoresearch(AutoresearchOp::ExperimentAdd {
                    island: 0,
                    mode: EpochMode::Explore,
                    parent_variants: vec!["v0".into()],
                    hypothesis: "h1".into(),
                    summary: "island 0 step".into(),
                    structural_change: false,
                    score: FiniteF64::new(8.0).unwrap(),
                    passed: false,
                    metrics: BTreeMap::new(),
                    bundle_blob: b.clone(),
                    diff_blob: None,
                    eval_blob: b.clone(),
                }),
                &|_| Ok(()),
            )
            .unwrap();
        journal
            .append(
                &SessionId::from("s-isl1"),
                false,
                LedgerOp::Autoresearch(AutoresearchOp::ExperimentAdd {
                    island: 1,
                    mode: EpochMode::Explore,
                    parent_variants: vec!["v0".into()],
                    hypothesis: "h2".into(),
                    summary: "island 1 secret step".into(),
                    structural_change: false,
                    score: FiniteF64::new(5.0).unwrap(),
                    passed: false,
                    metrics: BTreeMap::new(),
                    bundle_blob: b.clone(),
                    diff_blob: None,
                    eval_blob: b,
                }),
                &|_| Ok(()),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn warmup_diversity_gate_isolates_islands_until_epoch_unlocks() {
        let rig = researcher_rig();
        seed_ledger_with_two_islands(&rig);

        // During warm-up (`allow_cross_island_checkout: false`), island 0 cannot inspect or check out `v2` (from island 1).
        rig.shared.set_island_episode(IslandEpisodeMeta {
            island: 0,
            episode_index: 1,
            base_variant: "v1".into(),
            mode: EpochMode::Explore,
            allow_cross_island_checkout: false,
        });

        let inspect_other = rig.call("variant_inspect", json!({ "variant": "v2" })).await;
        assert_eq!(inspect_other.status, ToolStatus::Error);
        assert!(inspect_other.text.contains("Warm-up diversity gate"), "{}", inspect_other.text);

        let checkout_other = rig.call("variant_checkout", json!({ "variant": "v2" })).await;
        assert_eq!(checkout_other.status, ToolStatus::Error);
        assert!(checkout_other.text.contains("Warm-up diversity gate"), "{}", checkout_other.text);

        let lb_warmup = rig.call("variant_inspect", json!({ "variant": "leaderboard" })).await;
        assert_eq!(lb_warmup.status, ToolStatus::Ok);
        assert!(lb_warmup.text.contains("v1 [island-0]"), "{}", lb_warmup.text);
        assert!(!lb_warmup.text.contains("v2 [island-1]"), "warm-up leaderboard leaked cross-island variant: {}", lb_warmup.text);

        // Once epoch unlocks (`allow_cross_island_checkout: true`), cross-island variants appear on the leaderboard!
        let rig2 = researcher_rig();
        seed_ledger_with_two_islands(&rig2);
        rig2.shared.set_island_episode(IslandEpisodeMeta {
            island: 0,
            episode_index: 2,
            base_variant: "v1".into(),
            mode: EpochMode::Recombine { partner_variant: "v2".into() },
            allow_cross_island_checkout: true,
        });

        let lb_unlocked = rig2.call("variant_inspect", json!({ "variant": "leaderboard" })).await;
        assert_eq!(lb_unlocked.status, ToolStatus::Ok);
        assert!(lb_unlocked.text.contains("v2 [island-1]"), "{}", lb_unlocked.text);
    }

    #[tokio::test]
    async fn eval_submit_enforces_structural_change_and_recombine_partner_gates() {
        let rig = researcher_rig();
        seed_ledger_with_two_islands(&rig);

        // ESCAPE refuses `structural_change: false`.
        rig.shared.set_island_episode(IslandEpisodeMeta {
            island: 0,
            episode_index: 3,
            base_variant: "v1".into(),
            mode: EpochMode::Escape,
            allow_cross_island_checkout: true,
        });
        let esc_refused = rig
            .call(
                "eval_submit",
                json!({
                    "hypothesis": "tiny tweak",
                    "summary": "changed learning rate",
                    "parents": ["v1"],
                    "structural_change": false
                }),
            )
            .await;
        assert_eq!(esc_refused.status, ToolStatus::Error);
        assert!(
            esc_refused.text.contains("ESCAPE(stagnation reset): hyperparameter-only tweaks"),
            "{}",
            esc_refused.text
        );

        // RECOMBINE refuses `structural_change: false` and refuses omitting `partner_variant` from `parents`.
        let rig2 = researcher_rig();
        seed_ledger_with_two_islands(&rig2);
        rig2.shared.set_island_episode(IslandEpisodeMeta {
            island: 0,
            episode_index: 2,
            base_variant: "v1".into(),
            mode: EpochMode::Recombine { partner_variant: "v2".into() },
            allow_cross_island_checkout: true,
        });
        let rec_no_struct = rig2
            .call(
                "eval_submit",
                json!({
                    "hypothesis": "copy paste",
                    "summary": "minor tune",
                    "parents": ["v1", "v2"],
                    "structural_change": false
                }),
            )
            .await;
        assert_eq!(rec_no_struct.status, ToolStatus::Error);
        assert!(
            rec_no_struct.text.contains("RECOMBINE(with v2): hyperparameter-only tweaks"),
            "{}",
            rec_no_struct.text
        );

        let rec_missing_partner = rig2
            .call(
                "eval_submit",
                json!({
                    "hypothesis": "ignored partner",
                    "summary": "solo edit",
                    "parents": ["v1"],
                    "structural_change": true
                }),
            )
            .await;
        assert_eq!(rec_missing_partner.status, ToolStatus::Error);
        assert!(
            rec_missing_partner.text.contains("Episode mode is RECOMBINE with `v2`"),
            "{}",
            rec_missing_partner.text
        );
    }
}
