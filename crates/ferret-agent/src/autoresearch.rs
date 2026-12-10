//! Clean-room evaluation, glob confinement, and variant bundle materialization for Autoresearch.

use ferret_core::autoresearch_state::{EpochMode, FiniteF64, VariantBundle, VariantFileOp};
use ferret_core::blob::{BlobRef, BlobStore};
use ferret_tools::workcopy::{Changes, Manifest};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// Maximum bytes of unified diff stored for one submitted variant.
pub const VARIANT_DIFF_MAX_BYTES: usize = 256 * 1024;
/// Maximum bytes of a single mutable file admitted into a `VariantBundle` (16 MiB).
pub const VARIANT_FILE_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum crash/invalid-eval retries permitted inside a single island episode before settling.
pub const MAX_EVAL_CRASH_RETRIES: u32 = 2;

/// Authoritative episode metadata attached to an island child session by the Rust controller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IslandEpisodeMeta {
    pub island: u32,
    pub episode_index: u32,
    pub base_variant: String,
    pub mode: EpochMode,
    pub allow_cross_island_checkout: bool,
}

/// Compiled `mutable_globs` and `frozen_globs` policy for an autoresearch mission.
#[derive(Clone, Debug)]
pub struct GlobPolicy {
    mutable_raw: Vec<String>,
    frozen_raw: Vec<String>,
    mutable_set: GlobSet,
    frozen_set: GlobSet,
}

fn validate_glob_pattern(kind: &str, pat: &str) -> Result<String, String> {
    let trimmed = pat.trim().trim_start_matches("./");
    if trimmed.is_empty() {
        return Err(format!("`{kind}` contains an empty pattern."));
    }
    if trimmed.starts_with('/') {
        return Err(format!("`{kind}` pattern `{pat}` must be relative to the workspace root (no leading `/`)."));
    }
    for part in trimmed.split('/') {
        if part == ".." {
            return Err(format!("`{kind}` pattern `{pat}` cannot contain `..` traversal components."));
        }
    }
    let first = trimmed.split('/').next().unwrap_or_default();
    if matches!(first, ".git" | ".ferret") {
        return Err(format!("`{kind}` pattern `{pat}` cannot target reserved directory `{first}`."));
    }
    Ok(trimmed.to_string())
}

fn add_pattern_with_dir_expansion(builder: &mut GlobSetBuilder, kind: &str, pat: &str) -> Result<(), String> {
    let g = GlobBuilder::new(pat)
        .literal_separator(false)
        .build()
        .map_err(|e| format!("invalid `{kind}` glob `{pat}`: {e}"))?;
    builder.add(g);
    // If a directory prefix without wildcards was given (e.g. `methods` or `methods/`), also match `methods/**`.
    let clean = pat.trim_end_matches('/');
    if !clean.is_empty() && !clean.contains(['*', '?', '[', '{']) {
        if let Ok(sub) = GlobBuilder::new(&format!("{clean}/**")).literal_separator(false).build() {
            builder.add(sub);
        }
    }
    Ok(())
}

impl GlobPolicy {
    pub fn compile(mutable_globs: &[String], frozen_globs: &[String]) -> Result<Self, String> {
        if mutable_globs.is_empty() {
            return Err("`mutable_globs` must specify at least one relative path or glob.".into());
        }
        let mut m_builder = GlobSetBuilder::new();
        let mut m_raw = Vec::with_capacity(mutable_globs.len());
        for raw in mutable_globs {
            let norm = validate_glob_pattern("mutable_globs", raw)?;
            add_pattern_with_dir_expansion(&mut m_builder, "mutable_globs", &norm)?;
            m_raw.push(norm);
        }
        let mut f_builder = GlobSetBuilder::new();
        let mut f_raw = Vec::with_capacity(frozen_globs.len());
        for raw in frozen_globs {
            let norm = validate_glob_pattern("frozen_globs", raw)?;
            add_pattern_with_dir_expansion(&mut f_builder, "frozen_globs", &norm)?;
            f_raw.push(norm);
        }
        // Always freeze `.ferret-autoresearch/**` so harness scripts/configs placed there cannot be mutated.
        add_pattern_with_dir_expansion(&mut f_builder, "frozen_globs", ".ferret-autoresearch")?;
        let mutable_set = m_builder.build().map_err(|e| format!("cannot compile `mutable_globs`: {e}"))?;
        let frozen_set = f_builder.build().map_err(|e| format!("cannot compile `frozen_globs`: {e}"))?;
        Ok(Self { mutable_raw: m_raw, frozen_raw: f_raw, mutable_set, frozen_set })
    }

    pub fn is_mutable(&self, rel_path: &str) -> bool {
        let norm = rel_path.trim_start_matches("./");
        self.mutable_set.is_match(norm) && !self.frozen_set.is_match(norm)
    }

    pub fn is_frozen(&self, rel_path: &str) -> bool {
        let norm = rel_path.trim_start_matches("./");
        self.frozen_set.is_match(norm)
    }

    pub fn mutable_globs(&self) -> &[String] {
        &self.mutable_raw
    }

    pub fn frozen_globs(&self) -> &[String] {
        &self.frozen_raw
    }

    /// Resolve concrete paths inside `workspace` that must be write-protected in `SandboxCfg::protected_paths`.
    pub fn protected_paths_in(&self, workspace: &Path) -> Vec<String> {
        let mut out = BTreeSet::new();
        // Protect `.ferret-autoresearch` whether or not it already exists.
        out.insert(workspace.join(".ferret-autoresearch").display().to_string());

        // Protect any literal path prefixes in `frozen_globs` (even if not created yet).
        for pat in &self.frozen_raw {
            let clean = pat.trim_end_matches("/**").trim_end_matches("/*").trim_end_matches('/');
            if !clean.is_empty() && !clean.contains(['*', '?', '[', '{']) {
                out.insert(workspace.join(clean).display().to_string());
            }
        }

        // Also walk existing files in `workspace` matching `frozen_set`.
        let mut walk = ignore::WalkBuilder::new(workspace);
        walk.hidden(false)
            .parents(false)
            .ignore(false)
            .git_global(false)
            .git_ignore(true)
            .git_exclude(true)
            .require_git(false)
            .follow_links(false)
            .filter_entry(|e| !matches!(e.file_name().to_str(), Some(".git" | ".ferret")));
        for entry in walk.build().flatten() {
            if let Some(rel) = entry.path().strip_prefix(workspace).ok().and_then(Path::to_str) {
                if !rel.is_empty() && self.is_frozen(rel) {
                    out.insert(entry.path().display().to_string());
                }
            }
        }
        out.into_iter().collect()
    }
}

/// Ensure `rel` is a safe, strictly normal relative path with no `..`, `.git`, or `.ferret`.
pub fn check_safe_rel_path(rel: &str) -> Result<(), String> {
    if rel.is_empty() {
        return Err("empty relative path".into());
    }
    let p = Path::new(rel);
    let mut count = 0usize;
    for (i, comp) in p.components().enumerate() {
        match comp {
            Component::Normal(seg) => {
                if i == 0 && matches!(seg.to_str(), Some(".git" | ".ferret")) {
                    return Err(format!("reserved path `{rel}` cannot be part of a variant bundle"));
                }
                count += 1;
            }
            _ => return Err(format!("unsafe relative path `{rel}`")),
        }
    }
    if count == 0 {
        return Err(format!("invalid relative path `{rel}`"));
    }
    Ok(())
}

/// Verify that no parent directory component of `rel` inside `root` is a symlink.
fn ensure_no_symlink_ancestors(root: &Path, rel: &str) -> Result<PathBuf, String> {
    check_safe_rel_path(rel)?;
    let mut cur = root.to_path_buf();
    let comps: Vec<_> = Path::new(rel).components().collect();
    for (i, comp) in comps.iter().enumerate() {
        cur.push(comp);
        let is_last = i + 1 == comps.len();
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return Err(format!("refusing symlink at `{rel}` in variant workspace"));
            }
            if !is_last && !md.file_type().is_dir() {
                return Err(format!("non-directory ancestor in `{rel}`"));
            }
        }
    }
    Ok(cur)
}

/// List non-ignored relative file/symlink paths under `root` (excluding `.git` and `.ferret`).
fn listed_paths(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut walk = ignore::WalkBuilder::new(root);
    walk.hidden(false)
        .parents(false)
        .ignore(false)
        .git_global(false)
        .git_ignore(true)
        .git_exclude(true)
        .require_git(false)
        .follow_links(false)
        .filter_entry(|e| !matches!(e.file_name().to_str(), Some(".git" | ".ferret")));
    let mut out = BTreeSet::new();
    for entry in walk.build() {
        let entry = entry.map_err(|e| format!("cannot walk {}: {e}", root.display()))?;
        let Some(ft) = entry.file_type() else { continue };
        if !(ft.is_file() || ft.is_symlink()) {
            continue;
        }
        if let Some(rel) = entry.path().strip_prefix(root).ok().and_then(Path::to_str) {
            if !rel.is_empty() {
                out.insert(rel.to_string());
            }
        }
    }
    Ok(out)
}

/// Content-based comparison between `seed_dir` and `copy_dir` (immune to APFS/FICLONE inode
/// differences across separate directory clones and immune to reverted-mtime false positives).
pub fn changes_from_seed(seed_dir: &Path, copy_dir: &Path) -> Result<Changes, String> {
    let seed_set = listed_paths(seed_dir)?;
    let copy_set = listed_paths(copy_dir)?;
    let mut changes = Changes::default();

    for rel in &copy_set {
        let cpath = copy_dir.join(rel);
        if !seed_set.contains(rel) {
            changes.added.push(rel.clone());
            continue;
        }
        let spath = seed_dir.join(rel);
        let (Ok(smd), Ok(cmd)) = (std::fs::symlink_metadata(&spath), std::fs::symlink_metadata(&cpath)) else {
            changes.modified.push(rel.clone());
            continue;
        };
        if smd.file_type().is_symlink() != cmd.file_type().is_symlink() {
            changes.modified.push(rel.clone());
            continue;
        }
        if smd.file_type().is_symlink() {
            if std::fs::read_link(&spath).ok() != std::fs::read_link(&cpath).ok() {
                changes.modified.push(rel.clone());
            }
            continue;
        }
        let exec_same = (smd.permissions().mode() & 0o111 != 0) == (cmd.permissions().mode() & 0o111 != 0);
        if smd.len() != cmd.len() || !exec_same || std::fs::read(&spath).ok() != std::fs::read(&cpath).ok() {
            changes.modified.push(rel.clone());
        }
    }

    for rel in &seed_set {
        if !copy_set.contains(rel) && std::fs::symlink_metadata(copy_dir.join(rel)).is_err() {
            changes.deleted.push(rel.clone());
        }
    }

    Ok(changes)
}

/// Extract a self-contained [`VariantBundle`] (relative to `seed_dir`) from `copy_dir`,
/// enforcing that every added, modified, or deleted tracked file satisfies `policy.is_mutable`.
pub fn extract_variant_bundle(
    seed_dir: &Path,
    _seed_manifest: &Manifest,
    copy_dir: &Path,
    blobs: &BlobStore,
    policy: &GlobPolicy,
    parent_variants: Vec<String>,
) -> Result<(VariantBundle, Changes), String> {
    let changes = changes_from_seed(seed_dir, copy_dir)?;
    let mut violations = Vec::new();
    for rel in changes.added.iter().chain(changes.modified.iter()).chain(changes.deleted.iter()) {
        if !policy.is_mutable(rel) {
            violations.push(rel.clone());
        }
    }
    if !violations.is_empty() {
        violations.sort();
        violations.dedup();
        return Err(format!(
            "Refusing submission: {} modified/added/deleted path(s) lie outside `mutable_globs` ({}) or match `frozen_globs`: {}. Revert those files before calling `eval_submit`.",
            violations.len(),
            policy.mutable_globs().join(", "),
            violations.iter().take(10).cloned().collect::<Vec<_>>().join(", ")
        ));
    }

    let canon_root =
        std::fs::canonicalize(copy_dir).map_err(|e| format!("cannot resolve copy directory {}: {e}", copy_dir.display()))?;
    let mut files = BTreeMap::new();

    for rel in changes.added.iter().chain(changes.modified.iter()) {
        let full = ensure_no_symlink_ancestors(&canon_root, rel)?;
        let md = std::fs::symlink_metadata(&full)
            .map_err(|e| format!("cannot inspect `{rel}` in working copy: {e}"))?;
        if !md.file_type().is_file() {
            return Err(format!("`{rel}` is not a regular file; symbolic links and special files are refused in variants."));
        }
        if md.len() > VARIANT_FILE_MAX_BYTES {
            return Err(format!(
                "`{rel}` is {} MiB, exceeding the {} MiB per-file variant limit.",
                md.len() / (1024 * 1024),
                VARIANT_FILE_MAX_BYTES / (1024 * 1024)
            ));
        }
        let real = std::fs::canonicalize(&full).map_err(|e| format!("cannot canonicalize `{rel}`: {e}"))?;
        if !real.starts_with(&canon_root) {
            return Err(format!("`{rel}` escapes the working copy."));
        }
        let data = std::fs::read(&real).map_err(|e| format!("cannot read `{rel}`: {e}"))?;
        let blob = blobs
            .put_bytes(&data)
            .map_err(|e| format!("cannot store `{rel}` in blob store: {e}"))?
            .id;
        let mode = md.permissions().mode() & 0o777;
        files.insert(rel.clone(), VariantFileOp::Write { mode, blob });
    }

    for rel in &changes.deleted {
        check_safe_rel_path(rel)?;
        files.insert(rel.clone(), VariantFileOp::Delete);
    }

    Ok((VariantBundle { parent_variants, files }, changes))
}

/// Materialize `bundle` cleanly onto `target_dir` (which starts from or is reset to `seed_dir` across
/// all `policy.is_mutable` paths).
pub fn materialize_variant_bundle(
    seed_dir: &Path,
    _seed_manifest: &Manifest,
    target_dir: &Path,
    bundle: &VariantBundle,
    blobs: &BlobStore,
    policy: &GlobPolicy,
) -> Result<(), String> {
    let canon_target = std::fs::canonicalize(target_dir)
        .map_err(|e| format!("cannot canonicalize target copy {}: {e}", target_dir.display()))?;

    // 1. Remove any current mutable files in `target_dir` that did not exist in `seed_dir`,
    //    and restore any seed mutable files that were modified or deleted.
    if let Ok(cur_changes) = changes_from_seed(seed_dir, &canon_target) {
        for rel in &cur_changes.added {
            if policy.is_mutable(rel) {
                if let Ok(full) = ensure_no_symlink_ancestors(&canon_target, rel) {
                    let _ = std::fs::remove_file(full);
                }
            }
        }
        for rel in cur_changes.modified.iter().chain(cur_changes.deleted.iter()) {
            if policy.is_mutable(rel) {
                let src = seed_dir.join(rel);
                if let Ok(src_md) = std::fs::symlink_metadata(&src) {
                    if src_md.file_type().is_file() {
                        let dst = ensure_no_symlink_ancestors(&canon_target, rel)?;
                        if let Some(parent) = dst.parent() {
                            std::fs::create_dir_all(parent)
                                .map_err(|e| format!("cannot create parent directory for `{rel}`: {e}"))?;
                        }
                        let bytes = std::fs::read(&src)
                            .map_err(|e| format!("cannot read seed file `{rel}`: {e}"))?;
                        let _ = std::fs::remove_file(&dst);
                        std::fs::write(&dst, &bytes)
                            .map_err(|e| format!("cannot restore seed file `{rel}`: {e}"))?;
                        let _ = std::fs::set_permissions(&dst, src_md.permissions());
                    }
                }
            }
        }
    }

    // 2. Apply `bundle.files`.
    for (rel, op) in &bundle.files {
        if !policy.is_mutable(rel) {
            return Err(format!("bundle contains path `{rel}` outside `mutable_globs`"));
        }
        let dst = ensure_no_symlink_ancestors(&canon_target, rel)?;
        match op {
            VariantFileOp::Write { mode, blob } => {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create directory for `{rel}`: {e}"))?;
                }
                let bytes = blobs.read_all(blob).map_err(|e| format!("cannot read blob for `{rel}`: {e}"))?;
                // Unlink first so the written file always gets a distinct inode from any cloned copy.
                let _ = std::fs::remove_file(&dst);
                std::fs::write(&dst, &bytes).map_err(|e| format!("cannot write `{rel}`: {e}"))?;
                let safe_mode = if *mode & 0o111 != 0 { 0o755 } else { 0o644 };
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(safe_mode));
            }
            VariantFileOp::Delete => {
                if dst.exists() {
                    std::fs::remove_file(&dst).map_err(|e| format!("cannot remove `{rel}`: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

fn read_variant_utf8(seed_dir: &Path, blobs: &BlobStore, bundle: &VariantBundle, rel: &str) -> Option<String> {
    match bundle.files.get(rel) {
        Some(VariantFileOp::Delete) => None,
        Some(VariantFileOp::Write { blob, .. }) => {
            let bytes = blobs.read_all(blob).ok()?;
            String::from_utf8(bytes).ok()
        }
        None => {
            let path = seed_dir.join(rel);
            let md = std::fs::symlink_metadata(&path).ok()?;
            if !md.file_type().is_file() || md.len() > 512 * 1024 {
                return None;
            }
            std::fs::read_to_string(path).ok()
        }
    }
}

/// Build and store a bounded unified diff between `parent_bundle` and `next_bundle` in `blobs`.
pub fn store_bundle_diff(
    seed_dir: &Path,
    blobs: &BlobStore,
    parent_id: &str,
    parent_bundle: &VariantBundle,
    next_id_label: &str,
    next_bundle: &VariantBundle,
) -> Option<BlobRef> {
    let mut paths: BTreeSet<&String> = BTreeSet::new();
    paths.extend(parent_bundle.files.keys());
    paths.extend(next_bundle.files.keys());
    let mut diff = String::new();
    for rel in paths {
        if parent_bundle.files.get(rel) == next_bundle.files.get(rel) {
            continue;
        }
        let old = read_variant_utf8(seed_dir, blobs, parent_bundle, rel);
        let new = read_variant_utf8(seed_dir, blobs, next_bundle, rel);
        match (old, new) {
            (None, None) => {
                diff.push_str(&format!("Binary or large file changed: {rel}\n"));
            }
            (old_opt, new_opt) => {
                let old_s = old_opt.unwrap_or_default();
                let new_s = new_opt.unwrap_or_default();
                let text_diff = similar::TextDiff::from_lines(&old_s, &new_s);
                let u = text_diff
                    .unified_diff()
                    .context_radius(3)
                    .header(&format!("{parent_id}/{rel}"), &format!("{next_id_label}/{rel}"))
                    .to_string();
                if diff.len().saturating_add(u.len()) > VARIANT_DIFF_MAX_BYTES {
                    let rem = VARIANT_DIFF_MAX_BYTES.saturating_sub(diff.len());
                    let mut cut = rem;
                    while cut > 0 && !u.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    diff.push_str(&u[..cut]);
                    diff.push_str("\n... [diff truncated]\n");
                    break;
                }
                diff.push_str(&u);
            }
        }
    }
    if diff.trim().is_empty() {
        return None;
    }
    ferret_tools::view::store_text(blobs, diff.as_bytes()).ok().map(|(r, _)| r)
}

/// Parsed evaluation metrics emitted by `eval_train_cmd` or `eval_holdout_cmd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEval {
    pub score: FiniteF64,
    pub passed: bool,
    pub metrics: BTreeMap<String, FiniteF64>,
}

/// Parse evaluation JSON from either `json_file` (`$FERRET_EVAL_JSON`, if written by the command)
/// or the last JSON object containing `"score"` printed to `stdout_text`.
pub fn parse_eval_output(json_file: Option<&Path>, stdout_text: &str) -> Result<ParsedEval, String> {
    if let Some(p) = json_file {
        if let Ok(raw) = std::fs::read_to_string(p) {
            if !raw.trim().is_empty() {
                let val: Value = serde_json::from_str(raw.trim())
                    .map_err(|e| format!("`$FERRET_EVAL_JSON` is not valid JSON: {e}"))?;
                return extract_eval_json(&val);
            }
        }
    }

    // Check lines from bottom to top for a JSON object containing `"score"`.
    for line in stdout_text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                if val.get("score").is_some() {
                    return extract_eval_json(&val);
                }
            }
        }
    }

    // Fallback: entire stdout is a multi-line JSON object.
    let trimmed = stdout_text.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if val.get("score").is_some() {
                return extract_eval_json(&val);
            }
        }
    }

    Err(
        "Evaluation command exited 0 but emitted no JSON object with a numeric `\"score\"` field (neither written to `$FERRET_EVAL_JSON` nor printed as a JSON line on stdout, e.g. `{\"score\": 0.42, \"passed\": false}`)."
            .into(),
    )
}

fn extract_eval_json(val: &Value) -> Result<ParsedEval, String> {
    let Some(obj) = val.as_object() else {
        return Err("Evaluation output JSON must be an object containing `\"score\"`.".into());
    };
    let Some(score_val) = obj.get("score") else {
        return Err("Evaluation JSON object is missing the required `\"score\"` key.".into());
    };
    let Some(raw_score) = score_val.as_f64() else {
        return Err(format!("`\"score\"` must be a finite JSON number; got `{score_val}`."));
    };
    let score = FiniteF64::new(raw_score)?;
    let passed = obj
        .get("passed")
        .or_else(|| obj.get("target_met"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut metrics = BTreeMap::new();
    if let Some(sub) = obj.get("metrics").and_then(Value::as_object) {
        for (k, v) in sub {
            if let Some(num) = v.as_f64() {
                if let Ok(fin) = FiniteF64::new(num) {
                    metrics.insert(k.clone(), fin);
                }
            }
        }
    } else {
        for (k, v) in obj {
            if matches!(k.as_str(), "score" | "passed" | "target_met") {
                continue;
            }
            if let Some(num) = v.as_f64() {
                if let Ok(fin) = FiniteF64::new(num) {
                    metrics.insert(k.clone(), fin);
                }
            }
        }
    }

    Ok(ParsedEval { score, passed, metrics })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ferret_tools::workcopy::{self, Limits};

    #[test]
    fn glob_policy_enforces_mutable_and_frozen_boundaries() {
        let p = GlobPolicy::compile(
            &["methods/**".into(), "opt.py".into()],
            &["methods/frozen_base.py".into(), "eval/**".into()],
        )
        .unwrap();
        assert!(p.is_mutable("opt.py"));
        assert!(p.is_mutable("methods/v1/optimizer.py"));
        assert!(!p.is_mutable("methods/frozen_base.py"), "frozen_globs must override mutable_globs");
        assert!(!p.is_mutable("eval/run.py"));
        assert!(!p.is_mutable("README.md"));
        assert!(!p.is_mutable(".ferret-autoresearch/bench.sh"));

        assert!(GlobPolicy::compile(&["../escape".into()], &[]).is_err());
        assert!(GlobPolicy::compile(&["/abs/path".into()], &[]).is_err());
        assert!(GlobPolicy::compile(&[".git/config".into()], &[]).is_err());
    }

    #[test]
    fn bundle_extract_and_clean_room_materialize_strip_untracked_and_reject_out_of_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_ws");
        let seed = tmp.path().join("seed");
        let child = tmp.path().join("child");
        let eval_clean = tmp.path().join("eval_clean");
        let blobs = BlobStore::open(tmp.path().join("blobs")).unwrap();

        std::fs::create_dir_all(src.join("methods")).unwrap();
        std::fs::write(src.join("eval.py"), "SCORE = 1.0\n").unwrap();
        std::fs::write(src.join("methods/opt.py"), "LR = 0.1\n").unwrap();

        let limits = Limits { max_files: 1000, max_bytes: 0 };
        let made_seed = workcopy::make(&src, &seed, &limits, &|_| Ok(())).unwrap();
        workcopy::make(&seed, &child, &limits, &|_| Ok(())).unwrap();

        let policy = GlobPolicy::compile(&["methods/**".into()], &["eval.py".into()]).unwrap();

        // Tampering with `eval.py` in child copy is rejected!
        std::fs::write(child.join("eval.py"), "SCORE = 0.0\n").unwrap();
        std::fs::write(child.join("methods/opt.py"), "LR = 0.05\n").unwrap();
        let err =
            extract_variant_bundle(&seed, &made_seed.manifest, &child, &blobs, &policy, vec!["v0".into()]).unwrap_err();
        assert!(err.contains("eval.py"), "{err}");

        // Restore `eval.py` and add a new mutable file.
        std::fs::write(child.join("eval.py"), "SCORE = 1.0\n").unwrap();
        std::fs::write(child.join("methods/new_helper.py"), "MOMENTUM = 0.9\n").unwrap();
        let (bundle, _) =
            extract_variant_bundle(&seed, &made_seed.manifest, &child, &blobs, &policy, vec!["v0".into()]).unwrap();
        assert_eq!(bundle.files.len(), 2);

        // Materialize onto a fresh clean copy of `seed`.
        workcopy::make(&seed, &eval_clean, &limits, &|_| Ok(())).unwrap();
        materialize_variant_bundle(&seed, &made_seed.manifest, &eval_clean, &bundle, &blobs, &policy).unwrap();
        assert_eq!(std::fs::read_to_string(eval_clean.join("methods/opt.py")).unwrap(), "LR = 0.05\n");
        assert_eq!(std::fs::read_to_string(eval_clean.join("methods/new_helper.py")).unwrap(), "MOMENTUM = 0.9\n");
        assert_eq!(std::fs::read_to_string(eval_clean.join("eval.py")).unwrap(), "SCORE = 1.0\n");

        // Re-materializing empty seed bundle (`v0`) onto `eval_clean` removes `new_helper.py` and reverts `opt.py`!
        materialize_variant_bundle(
            &seed,
            &made_seed.manifest,
            &eval_clean,
            &VariantBundle::default(),
            &blobs,
            &policy,
        )
        .unwrap();
        assert!(!eval_clean.join("methods/new_helper.py").exists());
        assert_eq!(std::fs::read_to_string(eval_clean.join("methods/opt.py")).unwrap(), "LR = 0.1\n");
    }

    #[test]
    fn parse_eval_output_handles_stdout_lines_and_file_and_rejects_nan() {
        let out = "warming model...\nstep 1 loss=2.1\n{\"score\": 0.375, \"passed\": true, \"asr\": 0.85}\n";
        let parsed = parse_eval_output(None, out).unwrap();
        assert_eq!(parsed.score.get(), 0.375);
        assert!(parsed.passed);
        assert_eq!(parsed.metrics["asr"].get(), 0.85);

        assert!(parse_eval_output(None, "just logs, no json").is_err());
    }
}
