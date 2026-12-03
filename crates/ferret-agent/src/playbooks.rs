//! Progressive-disclosure methodology playbooks for packs.
//!
//! CONTRACT.
//!
//! ## On disk and embedded
//! A pack may optionally include a `playbooks/` directory containing UTF-8 Markdown files
//! (`*.md`). Built-in packs embed their seed playbooks via `include_str!`; filesystem packs
//! load every `*.md` file directly under `<pack_dir>/playbooks/` (sorted by filename; symlinks
//! escaping the pack directory are rejected).
//!
//! Each playbook file begins with YAML-like frontmatter delimited by `---` lines:
//! ```markdown
//! ---
//! name: waf-parser-differential
//! description: Probe WAF/validator vs backend parser differentials before ruling out blocked sinks.
//! tags: [webapp, waf, parser-differential]
//! ---
//! # ...markdown body...
//! ```
//! - `name`: required canonical slug (`[a-z0-9-]`, 1..=64 chars, starting and ending with
//!   `[a-z0-9]`). Unique within a pack.
//! - `description`: required single-line summary (1..=240 chars) shown in the frozen catalog.
//! - `tags`: optional list of non-empty strings (inline `[a, b]` or block `- a` list).
//! - Unknown or duplicate frontmatter keys, missing closing `---`, or empty bodies are load errors.
//!
//! ## KV-cache preservation (`PrefixGuard`)
//! - Only a compact, deterministic catalog (`- <name>: <description>`, sorted by slug via
//!   `BTreeMap`) is rendered into the frozen system prompt, and ONLY for roles granted a visible
//!   `playbook_read` tool in a pack that defines at least one playbook.
//! - Roles without `playbook_read` (or packs without playbooks) incur zero system-prompt bytes.
//! - Loading a full playbook happens via the read-only `playbook_read` tool, whose output is
//!   appended at the tail of the conversation as a standard `out:<handle>` tool result — never
//!   mutating the system prompt or tool list.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Maximum length of a playbook slug.
pub const MAX_NAME_LEN: usize = 64;
/// Maximum length of a playbook catalog description (in characters).
pub const MAX_DESCRIPTION_CHARS: usize = 240;

/// One validated methodology playbook belonging to a pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Playbook {
    pub name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub body: String,
}

/// Canonical playbook slug: 1..=64 ASCII chars of `[a-z0-9-]`, starting and ending with `[a-z0-9]`.
/// Rejects path separators, `..`, whitespace, control characters, and uppercase letters.
pub fn valid_playbook_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_LEN {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    is_alnum(bytes[0]) && is_alnum(bytes[bytes.len() - 1]) && bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

/// Strip matching surrounding single or double quotes from a YAML-like scalar value.
fn unquote(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.len() >= 2 && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\''))) {
        let quote = s.as_bytes()[0] as char;
        let inner = &s[1..s.len() - 1];
        if quote == '"' {
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some('n') => return Err("newlines are not allowed in single-line frontmatter values".into()),
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => out.push('\\'),
                    }
                } else {
                    out.push(c);
                }
            }
            Ok(out)
        } else {
            Ok(inner.replace("''", "'"))
        }
    } else {
        Ok(s.to_string())
    }
}

/// Parse an inline YAML-like list such as `[a, "b", 'c']`.
fn parse_inline_list(source_label: &str, raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .ok_or_else(|| format!("{source_label}: `tags` must be a `[...]` list or block `- tag` items"))?;
    let inner = inner.trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if let Some(q) = in_quote {
            if q == '"' && escaped {
                current.push('\\');
                current.push(ch);
                escaped = false;
                continue;
            }
            if q == '"' && ch == '\\' {
                escaped = true;
                continue;
            }
            current.push(ch);
            if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            current.push(ch);
        } else if ch == ',' {
            items.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if in_quote.is_some() {
        return Err(format!("{source_label}: unterminated quote in `tags`"));
    }
    items.push(current);

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let val = unquote(&item).map_err(|e| format!("{source_label}: invalid `tags` entry: {e}"))?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Err(format!("{source_label}: `tags` contains an empty entry"));
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

/// Parse one playbook file (`---` frontmatter + non-empty Markdown body).
pub fn parse_playbook(source_label: &str, text: &str) -> Result<Playbook, String> {
    let normalized = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n");
    let Some(rest) = normalized.strip_prefix("---\n") else {
        return Err(format!("{source_label}: playbook must start with `---` frontmatter"));
    };

    let mut fm_lines: Vec<&str> = Vec::new();
    let mut body_start: Option<usize> = None;
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end_matches('\n');
        if trimmed.trim() == "---" {
            body_start = Some(offset + line.len());
            break;
        }
        fm_lines.push(trimmed);
        offset += line.len();
    }
    let Some(body_offset) = body_start else {
        return Err(format!("{source_label}: playbook frontmatter is missing a closing `---`"));
    };

    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut tags: Option<Vec<String>> = None;
    let mut in_block_tags = false;

    for raw_line in fm_lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if in_block_tags {
            if let Some(item) = trimmed.strip_prefix("- ") {
                let val = unquote(item).map_err(|e| format!("{source_label}: invalid `tags` entry: {e}"))?;
                let val = val.trim();
                if val.is_empty() {
                    return Err(format!("{source_label}: `tags` contains an empty entry"));
                }
                tags.get_or_insert_with(Vec::new).push(val.to_string());
                continue;
            }
            if trimmed == "-" {
                return Err(format!("{source_label}: `tags` contains an empty entry"));
            }
            in_block_tags = false;
        }
        let Some((k, v)) = raw_line.split_once(':') else {
            return Err(format!("{source_label}: invalid frontmatter line \"{trimmed}\""));
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "name" => {
                if name.is_some() {
                    return Err(format!("{source_label}: duplicate frontmatter key `name`"));
                }
                let parsed = unquote(val).map_err(|e| format!("{source_label}: invalid `name`: {e}"))?;
                name = Some(parsed.trim().to_string());
            }
            "description" => {
                if description.is_some() {
                    return Err(format!("{source_label}: duplicate frontmatter key `description`"));
                }
                let parsed = unquote(val).map_err(|e| format!("{source_label}: invalid `description`: {e}"))?;
                description = Some(parsed.trim().to_string());
            }
            "tags" => {
                if tags.is_some() {
                    return Err(format!("{source_label}: duplicate frontmatter key `tags`"));
                }
                if val.is_empty() {
                    tags = Some(Vec::new());
                    in_block_tags = true;
                } else {
                    tags = Some(parse_inline_list(source_label, val)?);
                }
            }
            other => {
                return Err(format!(
                    "{source_label}: unknown frontmatter key `{other}` (allowed: `name`, `description`, `tags`)"
                ));
            }
        }
    }

    let name = name.ok_or_else(|| format!("{source_label}: frontmatter is missing required key `name`"))?;
    if !valid_playbook_name(&name) {
        return Err(format!(
            "{source_label}: `name` = \"{name}\" is invalid; use 1..={MAX_NAME_LEN} chars of a-z, 0-9 and `-`, starting and ending with a-z or 0-9"
        ));
    }

    let description =
        description.ok_or_else(|| format!("{source_label}: frontmatter is missing required key `description`"))?;
    if description.is_empty() {
        return Err(format!("{source_label}: `description` must not be empty"));
    }
    if description.contains('\n') || description.contains('\r') {
        return Err(format!("{source_label}: `description` must be a single line"));
    }
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(format!(
            "{source_label}: `description` exceeds {MAX_DESCRIPTION_CHARS} characters; keep catalog summaries compact"
        ));
    }

    let mut dedup_tags = Vec::new();
    let mut seen_tags = BTreeSet::new();
    for tag in tags.unwrap_or_default() {
        if seen_tags.insert(tag.clone()) {
            dedup_tags.push(tag);
        }
    }

    let body = rest[body_offset..].trim().to_string();
    if body.is_empty() {
        return Err(format!("{source_label}: playbook body is empty"));
    }

    Ok(Playbook { name, description, tags: dedup_tags, body })
}

/// Parse embedded `(relative_path, content)` playbook entries for a built-in pack.
pub fn parse_embedded_playbooks(label: &str, entries: &[(&str, &str)]) -> Result<BTreeMap<String, Playbook>, String> {
    let mut out: BTreeMap<String, Playbook> = BTreeMap::new();
    for &(rel, text) in entries {
        let src = format!("pack {label}: {rel}");
        let pb = parse_playbook(&src, text)?;
        if out.contains_key(&pb.name) {
            return Err(format!("pack {label}: duplicate playbook name \"{}\"", pb.name));
        }
        out.insert(pb.name.clone(), pb);
    }
    Ok(out)
}

/// Load optional `playbooks/*.md` files from a filesystem pack directory.
/// Symlinks escaping `pack_root` are rejected. A missing `playbooks/` directory returns an empty map.
pub fn load_playbooks_dir(
    label: &str,
    pack_dir: &Path,
    pack_root: &Path,
) -> Result<BTreeMap<String, Playbook>, String> {
    let pb_dir = pack_dir.join("playbooks");
    if !pb_dir.exists() {
        return Ok(BTreeMap::new());
    }
    let real_dir = std::fs::canonicalize(&pb_dir)
        .map_err(|e| format!("pack {label}: playbooks directory cannot be resolved: {e}"))?;
    if !real_dir.starts_with(pack_root) {
        return Err(format!("pack {label}: playbooks directory resolves outside the pack directory"));
    }
    if !real_dir.is_dir() {
        return Err(format!("pack {label}: `playbooks` must be a directory"));
    }

    let rd =
        std::fs::read_dir(&real_dir).map_err(|e| format!("pack {label}: playbooks directory cannot be listed: {e}"))?;
    let mut files = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("pack {label}: playbooks directory entry error: {e}"))?;
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !fname.ends_with(".md") {
            continue;
        }
        files.push((fname.to_string(), path));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out: BTreeMap<String, Playbook> = BTreeMap::new();
    for (fname, path) in files {
        let real =
            std::fs::canonicalize(&path).map_err(|e| format!("pack {label}: playbooks/{fname} cannot be read: {e}"))?;
        if !real.starts_with(pack_root) {
            return Err(format!("pack {label}: playbooks/{fname} resolves outside the pack directory"));
        }
        if !real.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&real)
            .map_err(|e| format!("pack {label}: playbooks/{fname} cannot be read as UTF-8 text: {e}"))?;
        let src = format!("pack {label}: playbooks/{fname}");
        let pb = parse_playbook(&src, &text)?;
        if out.contains_key(&pb.name) {
            return Err(format!("pack {label}: duplicate playbook name \"{}\" (in playbooks/{fname})", pb.name));
        }
        out.insert(pb.name.clone(), pb);
    }
    Ok(out)
}

/// Compact static catalog rendered into the frozen system prompt for roles with visible `playbook_read`.
/// Returns an empty string when the pack has no playbooks.
pub fn render_catalog(playbooks: &BTreeMap<String, Playbook>) -> String {
    if playbooks.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "# Playbooks\n\nOn-demand methodology playbooks for this pack. Call `playbook_read` with a slug below when the current task matches its scope:\n",
    );
    for pb in playbooks.values() {
        out.push_str(&format!("- {}: {}\n", pb.name, pb.description));
    }
    out.trim_end().to_string()
}

/// Human- and model-readable listing returned by `playbook_read` when `name` is omitted/empty.
pub fn format_listing(pack_name: &str, playbooks: &BTreeMap<String, Playbook>) -> String {
    if playbooks.is_empty() {
        return format!("No playbooks are defined for pack \"{pack_name}\".");
    }
    let mut out = format!("Playbooks available in pack `{pack_name}` ({}):\n", playbooks.len());
    for pb in playbooks.values() {
        if pb.tags.is_empty() {
            out.push_str(&format!("- {}: {}\n", pb.name, pb.description));
        } else {
            out.push_str(&format!("- {}: {} [tags: {}]\n", pb.name, pb.description, pb.tags.join(", ")));
        }
    }
    out
}

/// Full playbook content returned by `playbook_read` when a valid slug is requested.
pub fn format_playbook(pb: &Playbook) -> String {
    let mut out = format!("# Playbook: {}\n\n{}\n", pb.name, pb.description);
    if !pb.tags.is_empty() {
        out.push_str(&format!("Tags: {}\n", pb.tags.join(", ")));
    }
    out.push('\n');
    out.push_str(&pb.body);
    out.push('\n');
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn valid_and_invalid_playbook_names() {
        for good in ["a", "waf-parser-differential", "self-xss-2", "0-day"] {
            assert!(valid_playbook_name(good), "expected valid: {good}");
        }
        for bad in [
            "",
            "-leading",
            "trailing-",
            "Upper",
            "under_score",
            "has space",
            "../etc/passwd",
            "foo/bar",
            "foo\\bar",
            "..",
            &"a".repeat(MAX_NAME_LEN + 1),
        ] {
            assert!(!valid_playbook_name(bad), "expected invalid: {bad}");
        }
    }

    #[test]
    fn parses_inline_and_block_tags_and_crlf() {
        let inline = "---\r\nname: demo-guide\r\ndescription: \"Short summary\"\r\ntags: [vr, \"parser\", vr]\r\n---\r\n\r\n## Steps\r\n1. Run check.\r\n";
        let pb = parse_playbook("inline.md", inline).unwrap();
        assert_eq!(pb.name, "demo-guide");
        assert_eq!(pb.description, "Short summary");
        assert_eq!(pb.tags, vec!["vr".to_string(), "parser".to_string()]);
        assert_eq!(pb.body, "## Steps\n1. Run check.");

        let block = "---\n# comment\nname: 'block-guide'\ndescription: Block tags work.\ntags:\n  - webapp\n  - escalation\n---\nBody text.\n";
        let pb2 = parse_playbook("block.md", block).unwrap();
        assert_eq!(pb2.name, "block-guide");
        assert_eq!(pb2.description, "Block tags work.");
        assert_eq!(pb2.tags, vec!["webapp".to_string(), "escalation".to_string()]);
        assert_eq!(pb2.body, "Body text.");
    }

    #[test]
    fn rejects_malformed_frontmatter_and_empty_body() {
        assert!(parse_playbook("t", "no frontmatter").unwrap_err().contains("start with `---`"));
        assert!(parse_playbook("t", "---\nname: a\ndescription: b\n").unwrap_err().contains("closing `---`"));
        assert!(parse_playbook("t", "---\ndescription: b\n---\nbody").unwrap_err().contains("`name`"));
        assert!(parse_playbook("t", "---\nname: a\n---\nbody").unwrap_err().contains("`description`"));
        assert!(parse_playbook("t", "---\nname: Bad/Name\ndescription: b\n---\nbody").unwrap_err().contains("invalid"));
        assert!(parse_playbook("t", "---\nname: a\ndescription: b\nextra: 1\n---\nbody")
            .unwrap_err()
            .contains("`extra`"));
        assert!(parse_playbook("t", "---\nname: a\ndescription: b\n---\n   \n").unwrap_err().contains("empty"));
        let too_long = "x".repeat(MAX_DESCRIPTION_CHARS + 1);
        assert!(parse_playbook("t", &format!("---\nname: a\ndescription: {too_long}\n---\nbody"))
            .unwrap_err()
            .contains("exceeds"));
    }

    #[test]
    fn catalog_is_empty_without_playbooks_and_deterministic_with_them() {
        let empty = BTreeMap::new();
        assert_eq!(render_catalog(&empty), "");

        let mut map = BTreeMap::new();
        map.insert(
            "z-last".into(),
            Playbook { name: "z-last".into(), description: "Last.".into(), tags: vec![], body: "Z".into() },
        );
        map.insert(
            "a-first".into(),
            Playbook { name: "a-first".into(), description: "First.".into(), tags: vec!["t".into()], body: "A".into() },
        );
        let cat = render_catalog(&map);
        assert!(cat.starts_with("# Playbooks\n"));
        assert!(cat.find("- a-first: First.").unwrap() < cat.find("- z-last: Last.").unwrap());
        assert_eq!(cat, render_catalog(&map));
        assert!(!cat.contains("\nZ") && !cat.contains("\nA"), "catalog must not inline playbook bodies");
    }

    #[cfg(unix)]
    #[test]
    fn load_playbooks_dir_rejects_symlink_escape() {
        let d = tempfile::tempdir().unwrap();
        let pack_dir = d.path().join("p");
        fs::create_dir_all(pack_dir.join("playbooks")).unwrap();
        let outside = d.path().join("outside.md");
        fs::write(&outside, "---\nname: leak\ndescription: bad\n---\nsecret\n").unwrap();
        std::os::unix::fs::symlink(&outside, pack_dir.join("playbooks/leak.md")).unwrap();
        let root = fs::canonicalize(&pack_dir).unwrap();
        let err = load_playbooks_dir("p", &pack_dir, &root).unwrap_err();
        assert!(err.contains("outside"), "{err}");
    }
}
