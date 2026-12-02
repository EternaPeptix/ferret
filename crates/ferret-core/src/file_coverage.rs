//! Harness-tracked workspace source-file coverage analyzer.
//!
//! Pure, deterministic, cross-platform equivalent of file-open tracking over a workspace root and a
//! session event log. Enumerates bounded in-scope source files under the workspace (skipping VCS,
//! build, dependency, and Ferret state directories, and never following symlinks during enumeration),
//! canonicalizes paths recorded by `read`, `grep`, and `glob` tool calls/results strictly inside the
//! canonical workspace root, and reports a [`SourceCoverageSummary`] so both the model HUD and the
//! finish verifier/judge can see factual coverage and spot completion bias.

use crate::event::{Event, Record, ToolCall, ToolClass, ToolStatus, META_PATH};
use crate::ids::CallId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

/// Default upper bound on enumerated in-scope source files so huge repositories remain fast.
pub const DEFAULT_MAX_FILES: usize = 10_000;
/// Default maximum directory depth below the workspace root.
pub const DEFAULT_MAX_DEPTH: usize = 32;
/// Default number of uninspected in-scope source files sampled in [`SourceCoverageSummary`].
pub const DEFAULT_UNINSPECTED_SAMPLE_LIMIT: usize = 10;

/// Directory names excluded from workspace source-file enumeration by default.
pub const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".ferret",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".next",
    ".nuxt",
    ".cache",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "coverage",
    ".turbo",
];

/// Configuration bounds for [`analyze_workspace_coverage_with_config`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileCoverageConfig {
    pub max_files: usize,
    pub max_depth: usize,
    pub uninspected_sample_limit: usize,
    pub ignored_dirs: Vec<String>,
}

impl Default for FileCoverageConfig {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_depth: DEFAULT_MAX_DEPTH,
            uninspected_sample_limit: DEFAULT_UNINSPECTED_SAMPLE_LIMIT,
            ignored_dirs: DEFAULT_IGNORED_DIRS.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

/// Factual summary of in-scope workspace source files inspected during a session.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceCoverageSummary {
    /// Total in-scope source files enumerated under the workspace (bounded by `max_files`).
    pub total_in_scope: usize,
    /// Distinct in-scope source files opened successfully via `read`.
    pub files_read: usize,
    /// Distinct in-scope source files matched or listed via `grep`/`glob` (tracked separately from `files_read`).
    pub files_matched_or_listed: usize,
    /// Percentage of `total_in_scope` opened via `read`, rounded to one decimal place (`0.0` when empty).
    pub coverage_pct: f64,
    /// Deterministic sorted sample of in-scope source files not yet opened via `read`.
    pub uninspected_sample: Vec<String>,
    /// True when a deterministic sweep search/script (`rg`/`grep`/`semgrep`/`ast-grep`/`find`/`security_ingest`) ran.
    pub deterministic_sweep_ran: bool,
    /// True when workspace enumeration stopped at `max_files`.
    pub truncated: bool,
}

impl SourceCoverageSummary {
    /// Single concise factual line for `<harness-state>`, or `None` when no in-scope files exist.
    pub fn hud_line(&self) -> Option<String> {
        if self.total_in_scope == 0 {
            return None;
        }
        let cap = if self.truncated { "+" } else { "" };
        Some(format!("Source files read: {}/{}{cap} ({:.1}%)", self.files_read, self.total_in_scope, self.coverage_pct))
    }
}

/// Analyze workspace source-file coverage with [`FileCoverageConfig::default`].
pub fn analyze_workspace_coverage(workspace_root: &Path, records: &[Record]) -> SourceCoverageSummary {
    analyze_workspace_coverage_with_config(workspace_root, records, &FileCoverageConfig::default())
}

/// Analyze workspace source-file coverage using explicit bounds and ignore rules.
pub fn analyze_workspace_coverage_with_config(
    workspace_root: &Path,
    records: &[Record],
    cfg: &FileCoverageConfig,
) -> SourceCoverageSummary {
    let Ok(canon_root) = std::fs::canonicalize(workspace_root) else {
        return SourceCoverageSummary::default();
    };
    if !canon_root.is_dir() {
        return SourceCoverageSummary::default();
    }

    let (in_scope, truncated) = enumerate_source_files(&canon_root, cfg);
    let mut calls_by_id: HashMap<&CallId, &ToolCall> = HashMap::new();
    for rec in records {
        if let Event::ToolCall(tc) = &rec.event {
            calls_by_id.insert(&tc.call_id, tc);
        }
    }

    let mut read_files: BTreeSet<String> = BTreeSet::new();
    let mut discovery_files: BTreeSet<String> = BTreeSet::new();
    let mut deterministic_sweep_ran = false;

    for rec in records {
        let Event::ToolResult(tr) = &rec.event else { continue };
        if tr.status != ToolStatus::Ok {
            continue;
        }
        let call = calls_by_id.get(&tr.call_id).copied();

        match tr.name.as_str() {
            "read" => {
                let raw = tr
                    .meta
                    .get(META_PATH)
                    .and_then(Value::as_str)
                    .or_else(|| call.and_then(|c| c.args.get("path")).and_then(Value::as_str));
                if let Some(path) = raw {
                    if let Some(rel) = canonicalize_in_workspace(&canon_root, &canon_root, path) {
                        if in_scope.contains(&rel) {
                            read_files.insert(rel);
                        }
                    }
                }
            }
            "glob" => {
                let raw_base = call.and_then(|c| c.args.get("path")).and_then(Value::as_str);
                if raw_base.is_some_and(|p| p.trim().starts_with("out:")) {
                    continue;
                }
                let Some(search_base) = resolve_search_base(&canon_root, raw_base) else {
                    continue;
                };
                if search_base.is_file() {
                    if let Some(rel) = relative_posix(&canon_root, &search_base) {
                        if in_scope.contains(&rel) {
                            discovery_files.insert(rel);
                        }
                    }
                    continue;
                }
                for line in tr.text.lines() {
                    let trimmed = line.trim();
                    if should_skip_output_line(trimmed) {
                        continue;
                    }
                    if let Some(rel) = resolve_candidate(&canon_root, &search_base, trimmed) {
                        if in_scope.contains(&rel) {
                            discovery_files.insert(rel);
                        }
                    }
                }
            }
            "grep" => {
                let raw_base = call.and_then(|c| c.args.get("path")).and_then(Value::as_str);
                if raw_base.is_some_and(|p| p.trim().starts_with("out:")) {
                    continue;
                }
                let Some(search_base) = resolve_search_base(&canon_root, raw_base) else {
                    continue;
                };
                let mut matched_in_call: HashSet<String> = HashSet::new();
                if search_base.is_file() {
                    if let Some(rel) = relative_posix(&canon_root, &search_base) {
                        if in_scope.contains(&rel) {
                            matched_in_call.insert(rel.clone());
                            discovery_files.insert(rel);
                        }
                    }
                } else {
                    for line in tr.text.lines() {
                        let trimmed = line.trim();
                        if should_skip_output_line(trimmed) {
                            continue;
                        }
                        if let Some(candidate) = extract_grep_path_candidate(trimmed) {
                            if let Some(rel) = resolve_candidate(&canon_root, &search_base, candidate) {
                                if in_scope.contains(&rel) {
                                    matched_in_call.insert(rel.clone());
                                    discovery_files.insert(rel);
                                }
                            }
                        }
                    }
                    if grep_looks_like_sweep(call, matched_in_call.len()) {
                        deterministic_sweep_ran = true;
                    }
                }
            }
            "security_ingest" => {
                deterministic_sweep_ran = true;
            }
            _ => {
                if tr.name == "bash" || tr.class == ToolClass::Exec {
                    if let Some(cmd) =
                        call.and_then(|c| c.args.get("command").or_else(|| c.args.get("cmd"))).and_then(Value::as_str)
                    {
                        if command_looks_like_sweep(cmd) {
                            deterministic_sweep_ran = true;
                        }
                    }
                }
            }
        }
    }

    let total_in_scope = in_scope.len();
    let files_read = read_files.len();
    let files_matched_or_listed = discovery_files.len();
    let coverage_pct =
        if total_in_scope == 0 { 0.0 } else { ((files_read as f64) * 1000.0 / (total_in_scope as f64)).round() / 10.0 };
    let uninspected_sample = in_scope.difference(&read_files).take(cfg.uninspected_sample_limit).cloned().collect();

    SourceCoverageSummary {
        total_in_scope,
        files_read,
        files_matched_or_listed,
        coverage_pct,
        uninspected_sample,
        deterministic_sweep_ran,
        truncated,
    }
}

/// Enumerate bounded in-scope regular source files under `canon_root` without following symlinks.
fn enumerate_source_files(canon_root: &Path, cfg: &FileCoverageConfig) -> (BTreeSet<String>, bool) {
    let mut files = BTreeSet::new();
    let mut truncated = false;
    if cfg.max_files == 0 {
        return (files, false);
    }
    let ignored: HashSet<&str> = cfg.ignored_dirs.iter().map(String::as_str).collect();
    let mut stack: Vec<(PathBuf, usize)> = vec![(canon_root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let Ok(read_dir) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<(std::ffi::OsString, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in read_dir.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            entries.push((entry.file_name(), entry.path(), ft));
        }
        // Sort lexicographically so cap truncation is deterministic across filesystems.
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs: Vec<(PathBuf, usize)> = Vec::new();
        for (name, path, ft) in entries {
            // Never follow symlinks during enumeration (prevents loops, escape, and double-counting).
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if depth >= cfg.max_depth {
                    continue;
                }
                if let Some(name_str) = name.to_str() {
                    if ignored.contains(name_str) {
                        continue;
                    }
                }
                subdirs.push((path, depth + 1));
            } else if ft.is_file() {
                if !is_source_file(&path) {
                    continue;
                }
                if files.len() >= cfg.max_files {
                    truncated = true;
                    return (files, truncated);
                }
                if let Some(rel) = relative_posix(canon_root, &path) {
                    files.insert(rel);
                }
            }
        }
        // Push subdirectories in reverse order so DFS pops them in lexicographical order.
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    (files, truncated)
}

/// True when `path` is a recognized source code or security-relevant configuration file.
pub fn is_source_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower_name = file_name.to_ascii_lowercase();
    if lower_name.ends_with(".min.js")
        || lower_name.ends_with(".min.mjs")
        || lower_name.ends_with(".min.css")
        || lower_name.ends_with(".lock")
        || matches!(
            lower_name.as_str(),
            "cargo.lock"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "poetry.lock"
                | "gemfile.lock"
                | "composer.lock"
                | "go.sum"
                | "flake.lock"
        )
    {
        return false;
    }

    if matches!(
        file_name,
        "Dockerfile"
            | "Containerfile"
            | "Makefile"
            | "GNUmakefile"
            | "Justfile"
            | "Jenkinsfile"
            | "Vagrantfile"
            | "Procfile"
            | "CMakeLists.txt"
    ) {
        return true;
    }

    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hh"
            | "hpp"
            | "hxx"
            | "go"
            | "zig"
            | "nim"
            | "swift"
            | "kt"
            | "kts"
            | "java"
            | "scala"
            | "cs"
            | "fs"
            | "fsx"
            | "dart"
            | "m"
            | "mm"
            | "s"
            | "asm"
            | "py"
            | "pyi"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "rb"
            | "php"
            | "phtml"
            | "pl"
            | "pm"
            | "lua"
            | "sh"
            | "bash"
            | "zsh"
            | "ksh"
            | "ps1"
            | "psm1"
            | "ex"
            | "exs"
            | "erl"
            | "hrl"
            | "hs"
            | "ml"
            | "mli"
            | "clj"
            | "cljs"
            | "cljc"
            | "el"
            | "r"
            | "jl"
            | "groovy"
            | "gradle"
            | "vue"
            | "svelte"
            | "astro"
            | "html"
            | "htm"
            | "xml"
            | "xsl"
            | "xslt"
            | "sql"
            | "graphql"
            | "gql"
            | "proto"
            | "sol"
            | "vy"
            | "cairo"
            | "move"
            | "tf"
            | "tfvars"
            | "hcl"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "conf"
            | "cfg"
            | "nginx"
            | "cmake"
            | "mk"
            | "dockerfile"
            | "nix"
    )
}

fn resolve_search_base(canon_root: &Path, raw: Option<&str>) -> Option<PathBuf> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty() && *s != ".") else {
        return Some(canon_root.to_path_buf());
    };
    if raw.contains('\0') {
        return None;
    }
    let candidate = if Path::new(raw).is_absolute() { PathBuf::from(raw) } else { canon_root.join(raw) };
    let canon = std::fs::canonicalize(&candidate).ok()?;
    canon.starts_with(canon_root).then_some(canon)
}

fn resolve_candidate(canon_root: &Path, search_base: &Path, raw: &str) -> Option<String> {
    canonicalize_in_workspace(canon_root, search_base, raw).or_else(|| {
        if search_base != canon_root {
            canonicalize_in_workspace(canon_root, canon_root, raw)
        } else {
            None
        }
    })
}

/// Canonicalize `raw` (relative to `base_dir` unless absolute) and ensure it stays strictly inside
/// `canon_root`. Rejects symlink escapes, parent-directory escapes, NUL bytes, and `out:` handles.
pub fn canonicalize_in_workspace(canon_root: &Path, base_dir: &Path, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("out:") || trimmed.contains('\0') {
        return None;
    }
    let path = Path::new(trimmed);
    let candidate = if path.is_absolute() { path.to_path_buf() } else { base_dir.join(path) };
    let canon = std::fs::canonicalize(&candidate).ok()?;
    if !canon.starts_with(canon_root) || !canon.is_file() {
        return None;
    }
    relative_posix(canon_root, &canon)
}

fn relative_posix(canon_root: &Path, canon_file: &Path) -> Option<String> {
    let rel = canon_file.strip_prefix(canon_root).ok()?;
    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn should_skip_output_line(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed == "--"
        || trimmed.starts_with('[')
        || trimmed.starts_with("out:")
        || trimmed.starts_with("No file matched")
        || trimmed.starts_with("No match")
}

/// Extract a file path candidate from a `grep` output line (`path:line:text`, `path-line-text`,
/// `path (count)`, or plain `path`).
fn extract_grep_path_candidate(line: &str) -> Option<&str> {
    // 1. `path:123:matched line`
    if let Some(colon_idx) = line.find(':') {
        let rest = &line[colon_idx + 1..];
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len > 0 && rest.as_bytes().get(digits_len) == Some(&b':') {
            return Some(line[..colon_idx].trim());
        }
    }
    // 2. Context line `path-123-context line`
    for (idx, _) in line.match_indices('-') {
        let rest = &line[idx + 1..];
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len > 0 && rest.as_bytes().get(digits_len) == Some(&b'-') {
            return Some(line[..idx].trim());
        }
    }
    // 3. `files_only` / `mode: files` / `mode: count` -> `path/to/file.rs (4)`
    if let Some(open) = line.rfind(" (") {
        if line.ends_with(')') {
            let count = &line[open + 2..line.len() - 1];
            if !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()) {
                return Some(line[..open].trim());
            }
        }
    }
    Some(line)
}

fn grep_looks_like_sweep(call: Option<&ToolCall>, matched_files: usize) -> bool {
    if matched_files >= 2 {
        return true;
    }
    let Some(call) = call else {
        return false;
    };
    let pattern = call.args.get("pattern").and_then(Value::as_str).unwrap_or("");
    if pattern.contains('|') {
        return true;
    }
    if call.args.get("files_only").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    matches!(call.args.get("mode").and_then(Value::as_str), Some("files" | "count"))
}

/// Heuristic detector for whether a shell command performed a deterministic sweep/search.
pub fn command_looks_like_sweep(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    for segment in lower.split([';', '|', '&', '\n']) {
        let tokens: Vec<&str> = segment.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        // Skip leading env assignments (`FOO=1`) and wrappers (`env`, `timeout`, `nice`, `sudo`).
        let mut idx = 0;
        while idx < tokens.len() {
            let t = tokens[idx];
            if t.contains('=') && !t.starts_with('-') {
                idx += 1;
                continue;
            }
            if matches!(t, "env" | "command" | "nice" | "nohup") {
                idx += 1;
                continue;
            }
            break;
        }
        let Some(bin_raw) = tokens.get(idx).copied() else { continue };
        let bin = Path::new(bin_raw).file_name().and_then(|n| n.to_str()).unwrap_or(bin_raw);
        let rest = &tokens[idx + 1..];

        if matches!(
            bin,
            "rg" | "ripgrep"
                | "semgrep"
                | "ast-grep"
                | "sg"
                | "tree-sitter"
                | "bandit"
                | "gosec"
                | "brakeman"
                | "codeql"
                | "flawfinder"
                | "cppcheck"
                | "slither"
                | "fd"
                | "fdfind"
        ) {
            return true;
        }
        if matches!(bin, "grep" | "egrep" | "fgrep") {
            let recursive = rest.iter().any(|a| {
                *a == "--recursive"
                    || *a == "-r"
                    || *a == "-R"
                    || (a.starts_with('-') && !a.starts_with("--") && (a.contains('r') || a.contains('R')))
            });
            if recursive {
                return true;
            }
        }
        if bin == "git" && rest.first() == Some(&"grep") {
            return true;
        }
        if bin == "find" && rest.iter().any(|a| matches!(*a, "-name" | "-iname" | "-type" | "-exec" | "-regex")) {
            return true;
        }
        if matches!(bin, "python" | "python3" | "node")
            && (segment.contains("tree_sitter")
                || segment.contains("ast.")
                || segment.contains("import ast")
                || segment.contains("sink")
                || segment.contains("sweep"))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Author, ToolResult};
    use serde_json::json;
    use tempfile::tempdir;

    fn rec(seq: u64, event: Event) -> Record {
        Record { seq, ts_ms: seq, author: Author::Tool, prev: "0".repeat(64), event }
    }

    fn call(seq: u64, id: &str, name: &str, args: Value, class: ToolClass) -> Record {
        rec(
            seq,
            Event::ToolCall(ToolCall { call_id: CallId::from(id), req_id: "r".into(), name: name.into(), args, class }),
        )
    }

    fn res(seq: u64, id: &str, name: &str, class: ToolClass, status: ToolStatus, text: &str, meta: Value) -> Record {
        rec(
            seq,
            Event::ToolResult(ToolResult {
                exchanges: Vec::new(),
                call_id: CallId::from(id),
                name: name.into(),
                status,
                text: text.into(),
                output: None,
                cut: false,
                class,
                meta: meta.as_object().cloned().unwrap_or_default(),
                duration_ms: 1,
                images: Vec::new(),
            }),
        )
    }

    fn write_file(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, content).unwrap();
    }

    #[test]
    fn empty_and_nonexistent_workspaces_return_zero_summary() {
        let missing = Path::new("/nonexistent/ferret-file-coverage-dir-does-not-exist");
        let summary = analyze_workspace_coverage(missing, &[]);
        assert_eq!(summary, SourceCoverageSummary::default());
        assert_eq!(summary.hud_line(), None);

        let dir = tempdir().unwrap();
        let empty = analyze_workspace_coverage(dir.path(), &[]);
        assert_eq!(empty.total_in_scope, 0);
        assert_eq!(empty.files_read, 0);
        assert_eq!(empty.coverage_pct, 0.0);
        assert!(empty.uninspected_sample.is_empty());
        assert_eq!(empty.hud_line(), None);
    }

    #[test]
    fn ignores_vcs_build_dep_ferret_and_non_source_files() {
        let dir = tempdir().unwrap();
        write_file(dir.path(), "src/main.rs", "fn main() {}\n");
        write_file(dir.path(), "src/lib.rs", "pub fn x() {}\n");
        write_file(dir.path(), "scripts/check.py", "print(1)\n");
        // Ignored directories
        write_file(dir.path(), ".git/hooks/pre-commit.sh", "#!/bin/sh\n");
        write_file(dir.path(), "target/debug/gen.rs", "fn g() {}\n");
        write_file(dir.path(), "node_modules/pkg/index.js", "module.exports = 1;\n");
        write_file(dir.path(), ".ferret/session.rs", "fn s() {}\n");
        write_file(dir.path(), "__pycache__/mod.py", "x = 1\n");
        // Non-source / lock / minified files
        write_file(dir.path(), "Cargo.lock", "# lock\n");
        write_file(dir.path(), "web/bundle.min.js", "var a=1;\n");
        write_file(dir.path(), "assets/logo.png", "PNG");
        write_file(dir.path(), "README.md", "# readme\n");

        let summary = analyze_workspace_coverage(dir.path(), &[]);
        assert_eq!(summary.total_in_scope, 3);
        assert_eq!(summary.files_read, 0);
        assert_eq!(summary.coverage_pct, 0.0);
        assert_eq!(summary.uninspected_sample, vec!["scripts/check.py", "src/lib.rs", "src/main.rs"]);
        assert_eq!(summary.hud_line().as_deref(), Some("Source files read: 0/3 (0.0%)"));
    }

    #[test]
    fn canonicalizes_read_paths_and_separates_grep_and_glob_from_read() {
        let dir = tempdir().unwrap();
        write_file(dir.path(), "src/a.rs", "fn a() {}\n");
        write_file(dir.path(), "src/b.rs", "fn b() {}\n");
        write_file(dir.path(), "src/c.rs", "fn c() {}\n");
        write_file(dir.path(), "src/d.rs", "fn d() {}\n");

        let abs_a = dir.path().join("src/./a.rs");
        let abs_a_dup = dir.path().join("src/../src/a.rs");
        let records = vec![
            // Read src/a.rs twice under different spellings -> counts once.
            call(1, "c1", "read", json!({"path": "src/a.rs"}), ToolClass::Read),
            res(
                2,
                "c1",
                "read",
                ToolClass::Read,
                ToolStatus::Ok,
                "1\tfn a() {}",
                json!({"path": abs_a.to_str().unwrap()}),
            ),
            call(3, "c2", "read", json!({"path": abs_a_dup.to_str().unwrap()}), ToolClass::Read),
            res(
                4,
                "c2",
                "read",
                ToolClass::Read,
                ToolStatus::Ok,
                "1\tfn a() {}",
                json!({"path": abs_a_dup.to_str().unwrap()}),
            ),
            // Failed read of src/b.rs must NOT count as read.
            call(5, "c3", "read", json!({"path": "src/b.rs"}), ToolClass::Read),
            res(6, "c3", "read", ToolClass::Read, ToolStatus::Error, "denied", json!({"path": "src/b.rs"})),
            // grep matches src/b.rs and src/c.rs -> discovery only, NOT files_read!
            call(7, "c4", "grep", json!({"pattern": "fn b|fn c", "path": "src"}), ToolClass::Nav),
            res(8, "c4", "grep", ToolClass::Nav, ToolStatus::Ok, "b.rs:1:fn b() {}\nc.rs:1:fn c() {}\n", json!({})),
            // glob lists src/d.rs -> discovery only, NOT files_read!
            call(9, "c5", "glob", json!({"pattern": "**/*.rs"}), ToolClass::Nav),
            res(10, "c5", "glob", ToolClass::Nav, ToolStatus::Ok, "src/d.rs\n", json!({})),
        ];

        let summary = analyze_workspace_coverage(dir.path(), &records);
        assert_eq!(summary.total_in_scope, 4);
        assert_eq!(summary.files_read, 1, "only src/a.rs was successfully opened via read");
        assert_eq!(summary.files_matched_or_listed, 3, "b.rs, c.rs, d.rs discovered via grep/glob");
        assert_eq!(summary.coverage_pct, 25.0);
        assert!(summary.deterministic_sweep_ran, "multi-file/alternation grep counts as sweep");
        assert_eq!(summary.uninspected_sample, vec!["src/b.rs", "src/c.rs", "src/d.rs"]);
        assert_eq!(summary.hud_line().as_deref(), Some("Source files read: 1/4 (25.0%)"));
    }

    #[cfg(unix)]
    #[test]
    fn enforces_symlink_and_traversal_containment() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        write_file(outside.path(), "secret.rs", "const SECRET: &str = \"x\";\n");

        let ws = tempdir().unwrap();
        write_file(ws.path(), "src/real.rs", "pub fn ok() {}\n");
        // Symlink inside workspace escaping to outside file: must NEVER be enumerated or counted!
        symlink(outside.path().join("secret.rs"), ws.path().join("src/escape.rs")).unwrap();
        // Symlink inside workspace pointing to another in-workspace file: not double-enumerated,
        // and reading through it canonicalizes to `src/real.rs`.
        symlink(ws.path().join("src/real.rs"), ws.path().join("src/alias.rs")).unwrap();

        let escape_rel = format!("../{}/secret.rs", outside.path().file_name().unwrap().to_str().unwrap());
        let records = vec![
            // Attempted read of symlink escaping workspace and traversal path -> ignored.
            call(1, "c1", "read", json!({"path": "src/escape.rs"}), ToolClass::Read),
            res(
                2,
                "c1",
                "read",
                ToolClass::Read,
                ToolStatus::Ok,
                "secret",
                json!({"path": ws.path().join("src/escape.rs").to_str().unwrap()}),
            ),
            call(3, "c2", "read", json!({"path": escape_rel}), ToolClass::Read),
            res(
                4,
                "c2",
                "read",
                ToolClass::Read,
                ToolStatus::Ok,
                "secret",
                json!({"path": outside.path().join("secret.rs").to_str().unwrap()}),
            ),
            // Reading the in-workspace alias canonicalizes to `src/real.rs`.
            call(5, "c3", "read", json!({"path": "src/alias.rs"}), ToolClass::Read),
            res(
                6,
                "c3",
                "read",
                ToolClass::Read,
                ToolStatus::Ok,
                "ok",
                json!({"path": ws.path().join("src/alias.rs").to_str().unwrap()}),
            ),
        ];

        let summary = analyze_workspace_coverage(ws.path(), &records);
        assert_eq!(summary.total_in_scope, 1, "only real.rs enumerated, symlinks skipped");
        assert_eq!(summary.files_read, 1, "alias.rs canonicalized to real.rs; escaped symlink ignored");
        assert_eq!(summary.coverage_pct, 100.0);
        assert!(summary.uninspected_sample.is_empty());
    }

    #[test]
    fn respects_max_files_cap_deterministically_and_detects_sweep_commands() {
        let dir = tempdir().unwrap();
        for i in 0..5 {
            write_file(dir.path(), &format!("src/f{i}.rs"), "fn f() {}\n");
        }
        let cfg = FileCoverageConfig { max_files: 3, uninspected_sample_limit: 2, ..FileCoverageConfig::default() };
        let recs = vec![
            call(1, "b1", "bash", json!({"command": "rg -n 'unsafe|Command::new' src/"}), ToolClass::Exec),
            res(2, "b1", "bash", ToolClass::Exec, ToolStatus::Ok, "src/f0.rs:1:fn f() {}", json!({})),
        ];
        let summary = analyze_workspace_coverage_with_config(dir.path(), &recs, &cfg);
        assert_eq!(summary.total_in_scope, 3);
        assert!(summary.truncated);
        assert!(summary.deterministic_sweep_ran);
        assert_eq!(summary.uninspected_sample, vec!["src/f0.rs", "src/f1.rs"]);
        assert_eq!(summary.hud_line().as_deref(), Some("Source files read: 0/3+ (0.0%)"));

        assert!(command_looks_like_sweep("rg -n 'eval|exec' src/"));
        assert!(command_looks_like_sweep("grep -rnE 'unsafe' crates/"));
        assert!(command_looks_like_sweep("semgrep --config auto ."));
        assert!(command_looks_like_sweep("git grep Command::new"));
        assert!(!command_looks_like_sweep("cargo test -p ferret-core"));
        assert!(!command_looks_like_sweep("cat src/f0.rs"));
    }
}
