//! Deterministic vulnerability advisory export (GitHub Security Advisory Markdown and ASF plain text).
//!
//! CONTRACT.
//!
//! Pure, deterministic builder [`render_advisory`] from a folded [`LedgerState`] and [`BlobStore`]
//! (or [`render_advisory_without_blobs`]) to a human-reviewable vulnerability disclosure document.
//! Nothing in this module touches the network, invokes a model, or reads ambient secrets.
//!
//! - [`AdvisoryFormat::GhsaMarkdown`] emits GitHub Security Advisory Markdown (`### Summary`,
//!   `### Details` with validated repo-relative `file:line` traces and snippets, `### PoC` with
//!   bounded `poc_handle` excerpts in collision-proof code fences and attested `eN` evidence quotes,
//!   `### Impact` with CVSS 3.1 vector/score and CWE, and `### Remediation` with `fix_before` →
//!   `fix_after` diffs and `fix_verification`).
//! - [`AdvisoryFormat::AsfPlain`] emits an Apache Software Foundation (`security@apache.org`) plain-text
//!   report (`To:`, `Subject: [SECURITY] …`, `AI DISCLOSURE`, `SUMMARY`, `VERSION / TARGET`,
//!   `IMPACTED COMPONENT`, `ROOT CAUSE`, `DETAILED REPRODUCTION STEPS`, `IMPACT`,
//!   `COUNTEREVIDENCE & CONDITIONS`, `SUGGESTED FIX`) with zero Markdown headings (`#`), bold (`**`),
//!   or triple-backtick fences (` ``` `).
//! - When [`AdvisoryOptions::finding_id`] is `None`, all [`FindingStatus::Active`] findings are
//!   rendered in deterministic `(severity, Reverse(cvss), id)` order (or a clean empty-state note when
//!   none exist). When `Some(id)` is given, `id` resolves via exact ID, alias, or unambiguous prefix on
//!   [`crate::security_state::SecurityState::resolve`] and returns an actionable error sentence when no
//!   finding matches.
//! - Secret scrubbing via [`crate::sarif::Scrubber`] (`crate::sanitize`) is **enabled by default**
//!   (`sanitize: true`) across all finding prose, URLs, code snippets, fix suggestions, attested
//!   evidence quotes, and `poc_handle` blob excerpts.

use crate::blob::BlobStore;
use crate::ledger::{Evidence, LedgerState};
use crate::sarif::Scrubber;
use crate::security_state::{
    primary_sink_location, validate_relative_posix_path, CodeLocation, Finding, FindingSeverity, FindingStatus,
};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

pub const DEFAULT_MAX_POC_LINES: usize = 80;
const MAX_POC_BYTES: usize = 8192;
const ASF_SUBJECT_MAX_CHARS: usize = 90;

/// Output format for [`render_advisory`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryFormat {
    /// GitHub Security Advisory (GHSA) Markdown.
    #[default]
    GhsaMarkdown,
    /// Apache Software Foundation (`security@apache.org`) plain-text email report.
    AsfPlain,
}

impl AdvisoryFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "ghsa" | "ghsa_markdown" | "markdown" | "md" => Ok(Self::GhsaMarkdown),
            "asf" | "asf_plain" | "asf-plain" | "plain" | "text" | "txt" => Ok(Self::AsfPlain),
            other => Err(format!(
                "Unknown advisory format `{other}`; choose `ghsa_markdown` (`ghsa`, `md`) or `asf_plain` (`asf-plain`, `asf`, `txt`)."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GhsaMarkdown => "ghsa_markdown",
            Self::AsfPlain => "asf_plain",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::GhsaMarkdown => "text/markdown; charset=utf-8",
            Self::AsfPlain => "text/plain; charset=utf-8",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::GhsaMarkdown => "md",
            Self::AsfPlain => "txt",
        }
    }
}

/// Options controlling deterministic advisory generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvisoryOptions {
    pub format: AdvisoryFormat,
    /// Optional single finding ID, alias, or unambiguous `>= 4`-char prefix.
    pub finding_id: Option<String>,
    pub mission_id: Option<String>,
    /// Optional project or repository name (for example `"Apache Superset"` or `"acme/app"`).
    pub project: Option<String>,
    /// Optional tested version or commit SHA.
    pub version: Option<String>,
    /// Optional recipient email for [`AdvisoryFormat::AsfPlain`] (defaults to `"security@apache.org"`).
    pub recipient: Option<String>,
    /// Include [`FindingStatus::Withdrawn`] findings when `finding_id` is `None`. Defaults to `false`.
    pub include_withdrawn: bool,
    /// Scrub credentials, tokens, JWTs, auth headers, URL userinfo, and `extra_secrets`. Defaults to `true`.
    pub sanitize: bool,
    /// Additional literal secret strings to redact when `sanitize` is `true`.
    pub extra_secrets: Vec<String>,
    /// Maximum lines to inline from a finding's `poc_handle` blob (`0` disables blob inlining).
    pub max_poc_lines: usize,
}

impl Default for AdvisoryOptions {
    fn default() -> Self {
        Self {
            format: AdvisoryFormat::GhsaMarkdown,
            finding_id: None,
            mission_id: None,
            project: None,
            version: None,
            recipient: None,
            include_withdrawn: false,
            sanitize: true,
            extra_secrets: Vec::new(),
            max_poc_lines: DEFAULT_MAX_POC_LINES,
        }
    }
}

/// Render a deterministic vulnerability advisory from `ledger` and `blobs`.
pub fn render_advisory(
    ledger: &LedgerState,
    blobs: &BlobStore,
    opts: &AdvisoryOptions,
) -> Result<String, String> {
    render_advisory_inner(ledger, Some(blobs), opts)
}

/// Render a deterministic vulnerability advisory from `ledger` without opening a [`BlobStore`]
/// (`poc_handle` references are cited by handle without inlining blob contents).
pub fn render_advisory_without_blobs(
    ledger: &LedgerState,
    opts: &AdvisoryOptions,
) -> Result<String, String> {
    render_advisory_inner(ledger, None, opts)
}

/// Write a rendered advisory atomically to `output_path` via a sibling temp file + rename.
pub fn write_advisory_report(
    output_path: &Path,
    ledger: &LedgerState,
    blobs: &BlobStore,
    opts: &AdvisoryOptions,
) -> Result<(), String> {
    let rendered = render_advisory(ledger, blobs, opts)?;
    if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Advisory directory `{}` could not be created: {e}.", parent.display()))?;
    }
    let file_name = output_path.file_name().and_then(|n| n.to_str()).unwrap_or("advisory.md");
    let tmp_path = output_path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(rendered.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp_path, output_path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Advisory `{}` could not be written: {e}.", output_path.display()));
    }
    Ok(())
}

fn render_advisory_inner(
    ledger: &LedgerState,
    blobs: Option<&BlobStore>,
    opts: &AdvisoryOptions,
) -> Result<String, String> {
    let findings = select_findings(ledger, opts.finding_id.as_deref(), opts.include_withdrawn)?;
    let scrub = Scrubber::new(opts.sanitize, &opts.extra_secrets);
    let ev_by_id: HashMap<&str, &Evidence> = ledger.evidence.iter().map(|e| (e.id.as_str(), e)).collect();

    if findings.is_empty() {
        return Ok(match opts.format {
            AdvisoryFormat::GhsaMarkdown => {
                let mut s = String::from("# Security Advisory\n\nNo active security findings recorded.\n");
                if let Some(mid) = non_empty(opts.mission_id.as_deref()) {
                    s.push_str(&format!("\nMission: `{}`\n", scrub_text_and_inline_urls(&scrub, mid)));
                }
                s
            }
            AdvisoryFormat::AsfPlain => {
                let mut s = String::from("NO ACTIVE SECURITY FINDINGS RECORDED\n");
                if let Some(mid) = non_empty(opts.mission_id.as_deref()) {
                    s.push_str(&format!(
                        "  Mission: {}\n",
                        strip_markdown(&scrub_text_and_inline_urls(&scrub, mid))
                    ));
                }
                s
            }
        });
    }

    let single = findings.len() == 1;
    let mut blocks = Vec::with_capacity(findings.len());
    for finding in findings {
        let poc_blob = read_poc_excerpt(finding, blobs, opts.max_poc_lines, &scrub);
        match opts.format {
            AdvisoryFormat::GhsaMarkdown => {
                blocks.push(render_ghsa_one(finding, single, poc_blob.as_ref(), &ev_by_id, opts, &scrub));
            }
            AdvisoryFormat::AsfPlain => {
                blocks.push(render_asf_one(finding, poc_blob.as_ref(), &ev_by_id, opts, &scrub));
            }
        }
    }

    let sep = match opts.format {
        AdvisoryFormat::GhsaMarkdown => "\n---\n\n",
        AdvisoryFormat::AsfPlain => "\n========================================================================\n\n",
    };
    Ok(blocks.join(sep))
}

fn select_findings<'a>(
    ledger: &'a LedgerState,
    finding_id: Option<&str>,
    include_withdrawn: bool,
) -> Result<Vec<&'a Finding>, String> {
    if let Some(wanted) = non_empty(finding_id) {
        if let Some(f) = ledger.security.findings.get(wanted) {
            return Ok(vec![f]);
        }
        if let Ok(resolved) = ledger.security.resolve(wanted) {
            if let Some(f) = ledger.security.findings.get(&resolved) {
                return Ok(vec![f]);
            }
        }
        return Err(format!(
            "Finding `{wanted}` does not exist in this mission's security ledger; inspect available IDs with `ferret findings` or `security_query`."
        ));
    }

    let mut active: Vec<&Finding> = ledger
        .security
        .findings
        .values()
        .filter(|f| include_withdrawn || f.status == FindingStatus::Active)
        .collect();
    active.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| Reverse(a.cvss).cmp(&Reverse(b.cvss)))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(active)
}

struct PocExcerpt {
    handle: String,
    text: String,
    shown_lines: u64,
    total_lines: u64,
}

fn read_poc_excerpt(
    finding: &Finding,
    blobs: Option<&BlobStore>,
    max_lines: usize,
    scrub: &Scrubber<'_>,
) -> Option<PocExcerpt> {
    let handle = non_empty(finding.poc_handle.as_deref())?;
    let Some(store) = blobs else {
        return Some(PocExcerpt {
            handle: handle.to_string(),
            text: String::new(),
            shown_lines: 0,
            total_lines: 0,
        });
    };
    if max_lines == 0 {
        return Some(PocExcerpt {
            handle: handle.to_string(),
            text: String::new(),
            shown_lines: 0,
            total_lines: 0,
        });
    }
    let Ok(blob_id) = store.resolve(handle) else {
        return Some(PocExcerpt {
            handle: handle.to_string(),
            text: String::new(),
            shown_lines: 0,
            total_lines: 0,
        });
    };
    let Ok(slice) = store.read_lines(&blob_id, 1, max_lines as u64) else {
        return Some(PocExcerpt {
            handle: handle.to_string(),
            text: String::new(),
            shown_lines: 0,
            total_lines: 0,
        });
    };
    if slice.text.bytes().any(|b| b == 0) || slice.text.contains('\u{FFFD}') {
        return Some(PocExcerpt {
            handle: handle.to_string(),
            text: String::new(),
            shown_lines: 0,
            total_lines: slice.total,
        });
    }
    let bounded = truncate_utf8(&slice.text, MAX_POC_BYTES);
    let scrubbed = scrub_text_and_inline_urls(scrub, bounded);
    Some(PocExcerpt {
        handle: handle.to_string(),
        text: scrubbed,
        shown_lines: slice.last,
        total_lines: slice.total,
    })
}

/// Scrub both free-text secrets (`Scrubber::text`) and embedded `http(s)://` URL query/userinfo
/// secrets (`Scrubber::url`) inside prose, PoC scripts, snippets, and quotes without slicing inside
/// multi-byte UTF-8 code points.
fn scrub_text_and_inline_urls(scrub: &Scrubber<'_>, raw: &str) -> String {
    let mut url_scrubbed = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    while let Some(rel) = raw.get(cursor..).and_then(|s| s.find("://")) {
        let sep_at = cursor + rel;
        let prefix = raw.get(cursor..sep_at).unwrap_or("");
        let scheme_start = prefix
            .char_indices()
            .rfind(|(_, c)| !c.is_ascii_alphabetic())
            .map_or(cursor, |(p, c)| cursor + p + c.len_utf8());
        let scheme = raw.get(scheme_start..sep_at).unwrap_or("");
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            let next = sep_at + 3;
            url_scrubbed.push_str(raw.get(cursor..next).unwrap_or(""));
            cursor = next;
            continue;
        }
        url_scrubbed.push_str(raw.get(cursor..scheme_start).unwrap_or(""));
        let after_scheme = raw.get(scheme_start..).unwrap_or("");
        let mut url_end = after_scheme
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | '`' | '(' | ')' | '<' | '>' | '[' | ']' | '“' | '”' | '‘' | '’' | '—' | '–'
                    )
            })
            .map_or(raw.len(), |off| scheme_start + off);
        while url_end > sep_at + 3 {
            let Some(last_ch) = raw.get(..url_end).and_then(|s| s.chars().next_back()) else {
                break;
            };
            if matches!(last_ch, '.' | ',' | ';') {
                url_end -= last_ch.len_utf8();
            } else {
                break;
            }
        }
        url_scrubbed.push_str(&scrub.url(raw.get(scheme_start..url_end).unwrap_or("")));
        cursor = url_end;
    }
    url_scrubbed.push_str(raw.get(cursor..).unwrap_or(""));
    scrub.text(&url_scrubbed).into_owned()
}

fn render_ghsa_one(
    f: &Finding,
    single: bool,
    poc_blob: Option<&PocExcerpt>,
    ev_by_id: &HashMap<&str, &Evidence>,
    opts: &AdvisoryOptions,
    scrub: &Scrubber<'_>,
) -> String {
    let mut out = String::new();
    let h_prefix = if single { "#" } else { "##" };
    let title = scrub_text_and_inline_urls(scrub, &f.title);
    out.push_str(&format!("{h_prefix} {}\n\n", one_line(&title)));

    if f.status == FindingStatus::Withdrawn {
        let why = f
            .withdrawn_reason
            .as_deref()
            .map(|r| scrub_text_and_inline_urls(scrub, r))
            .unwrap_or_else(|| "withdrawn".to_string());
        out.push_str(&format!("> **Status: WITHDRAWN** — {}\n\n", one_line(&why)));
    }

    let mut meta = Vec::new();
    meta.push(format!("**Finding:** `{}`", f.id));
    meta.push(format!("**Severity:** {}", severity_title(f.severity)));
    if let Some(score) = f.cvss {
        if let Some(vec) = non_empty(f.cvss_vector.as_deref()) {
            meta.push(format!("**CVSS:** {} (`{vec}`)", score.format_one_decimal()));
        } else {
            meta.push(format!("**CVSS:** {}", score.format_one_decimal()));
        }
    }
    if let Some(cwe) = non_empty(f.cwe.as_deref()) {
        meta.push(format!("**CWE:** {cwe}"));
    }
    if let Some(cve) = non_empty(f.cve.as_deref()) {
        meta.push(format!("**CVE:** {cve}"));
    }
    meta.push(format!("**Confidence:** {}", f.confidence.as_str()));
    out.push_str(&meta.join(" | "));
    out.push('\n');

    let mut loc_meta = Vec::new();
    if let Some(proj) = non_empty(opts.project.as_deref()) {
        loc_meta.push(format!("**Project:** `{}`", one_line(&scrub_text_and_inline_urls(scrub, proj))));
    }
    if !f.target.trim().is_empty() {
        loc_meta.push(format!("**Target:** `{}`", one_line(&scrub.url(&f.target))));
    }
    if let Some(ep) = non_empty(f.endpoint.as_deref()) {
        let ep_clean = scrub.url(ep);
        if let Some(m) = non_empty(f.method.as_deref()) {
            loc_meta.push(format!("**Endpoint:** `{m} {}`", one_line(&ep_clean)));
        } else {
            loc_meta.push(format!("**Endpoint:** `{}`", one_line(&ep_clean)));
        }
    }
    if let Some(ver) = non_empty(opts.version.as_deref()) {
        loc_meta.push(format!("**Tested Version:** `{}`", one_line(&scrub_text_and_inline_urls(scrub, ver))));
    }
    if let Some(mid) = non_empty(opts.mission_id.as_deref()) {
        loc_meta.push(format!("**Mission:** `{}`", one_line(&scrub_text_and_inline_urls(scrub, mid))));
    }
    if !loc_meta.is_empty() {
        out.push_str(&loc_meta.join(" | "));
        out.push('\n');
    }

    out.push_str("\n### Summary\n\n");
    out.push_str(scrub_text_and_inline_urls(scrub, &f.description).trim());
    out.push_str("\n\n### Details\n\n");
    if let Some(tech) = non_empty(f.technical_analysis.as_deref()) {
        out.push_str(scrub_text_and_inline_urls(scrub, tech).trim());
        out.push_str("\n\n");
    } else {
        out.push_str(scrub_text_and_inline_urls(scrub, &f.description).trim());
        out.push_str("\n\n");
    }

    let safe_locs = valid_locations(&f.code_locations);
    if !safe_locs.is_empty() {
        out.push_str("Code trace:\n\n");
        for (file, loc) in &safe_locs {
            let span = if loc.end_line > loc.start_line {
                format!("{file}:{}-{}", loc.start_line, loc.end_line)
            } else {
                format!("{file}:{}", loc.start_line)
            };
            match non_empty(loc.label.as_deref()) {
                Some(lbl) => out.push_str(&format!("- `{span}` — {}\n", one_line(&scrub_text_and_inline_urls(scrub, lbl)))),
                None => out.push_str(&format!("- `{span}`\n")),
            }
            if let Some(snip) = non_empty(loc.snippet.as_deref()) {
                let clean = scrub_text_and_inline_urls(scrub, snip);
                out.push_str(&fenced_block("", clean.trim_end()));
            }
        }
        out.push('\n');
    }

    if let Some(assump) = non_empty(f.assumptions.as_deref()) {
        out.push_str(&format!("**Preconditions / Assumptions:** {}\n\n", scrub_text_and_inline_urls(scrub, assump).trim()));
    }
    out.push_str(&format!("**Counterevidence Checked:** {}\n\n", scrub_text_and_inline_urls(scrub, &f.counterevidence).trim()));
    if let Some(rat) = non_empty(f.confidence_rationale.as_deref()) {
        out.push_str(&format!("**Confidence Rationale:** {}\n\n", scrub_text_and_inline_urls(scrub, rat).trim()));
    }

    out.push_str("### PoC\n\n");
    let mut wrote_poc = false;
    if let Some(desc) = non_empty(f.poc_description.as_deref()) {
        out.push_str(scrub_text_and_inline_urls(scrub, desc).trim());
        out.push_str("\n\n");
        wrote_poc = true;
    }
    if let Some(ex) = poc_blob {
        if !ex.text.trim().is_empty() {
            if ex.total_lines > ex.shown_lines && ex.shown_lines > 0 {
                out.push_str(&format!(
                    "Stored reproducer (`{}`, lines 1–{} of {}):\n",
                    ex.handle, ex.shown_lines, ex.total_lines
                ));
            } else {
                out.push_str(&format!("Stored reproducer (`{}`):\n", ex.handle));
            }
            out.push_str(&fenced_block("", ex.text.trim_end()));
            out.push('\n');
            wrote_poc = true;
        } else {
            out.push_str(&format!("Stored reproducer handle: `{}`.\n\n", ex.handle));
            wrote_poc = true;
        }
    }
    let ev_lines = render_evidence_md(&f.evidence, ev_by_id, scrub);
    if !ev_lines.is_empty() {
        out.push_str("Attested evidence:\n\n");
        out.push_str(&ev_lines);
        out.push('\n');
        wrote_poc = true;
    }
    if !wrote_poc {
        out.push_str("See code trace and evidence references above.\n\n");
    }

    out.push_str("### Impact\n\n");
    out.push_str(scrub_text_and_inline_urls(scrub, &f.impact).trim());
    out.push_str("\n\n");
    out.push_str(&format!(
        "**Severity Conditions:** {}\n\n",
        scrub_text_and_inline_urls(scrub, &f.severity_change_conditions).trim()
    ));

    out.push_str("### Remediation\n\n");
    let mut wrote_fix = false;
    if let Some(rem) = non_empty(f.remediation_steps.as_deref()) {
        out.push_str(scrub_text_and_inline_urls(scrub, rem).trim());
        out.push_str("\n\n");
        wrote_fix = true;
    }
    for (file, loc) in &safe_locs {
        let (Some(before), Some(after)) = (non_empty(loc.fix_before.as_deref()), non_empty(loc.fix_after.as_deref()))
        else {
            continue;
        };
        let diff = format_unified_snippet(
            file,
            loc.start_line,
            &scrub_text_and_inline_urls(scrub, before),
            &scrub_text_and_inline_urls(scrub, after),
        );
        out.push_str(&fenced_block("diff", diff.trim_end()));
        out.push('\n');
        wrote_fix = true;
    }
    if let Some(verif) = non_empty(f.fix_verification.as_deref()) {
        out.push_str(&format!("**Fix Verification:** {}\n\n", scrub_text_and_inline_urls(scrub, verif).trim()));
        wrote_fix = true;
    }
    if !wrote_fix {
        out.push_str("No automated patch recorded; remediate the unsafe sink identified in Details.\n");
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn render_asf_one(
    f: &Finding,
    poc_blob: Option<&PocExcerpt>,
    ev_by_id: &HashMap<&str, &Evidence>,
    opts: &AdvisoryOptions,
    scrub: &Scrubber<'_>,
) -> String {
    let mut out = String::new();
    let recipient = non_empty(opts.recipient.as_deref())
        .map(|r| strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, r))))
        .unwrap_or_else(|| "security@apache.org".to_string());
    let project = non_empty(opts.project.as_deref())
        .map(|p| strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, p))))
        .unwrap_or_else(|| {
            let t = scrub.url(&f.target);
            let stripped = strip_markdown(&one_line(&t));
            if stripped.is_empty() { "Target Project".to_string() } else { stripped }
        });
    let raw_title = strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, &f.title)));
    let subject_body = format!("{project}: {raw_title}");
    let subject_cut = truncate_chars(&subject_body, ASF_SUBJECT_MAX_CHARS);

    out.push_str(&format!("To: {recipient}\n"));
    out.push_str(&format!("Subject: [SECURITY] {subject_cut}\n\n"));
    out.push_str("Dear Security Team,\n\n");
    out.push_str(&format!(
        "We would like to report a security vulnerability affecting {project}.\n\n"
    ));

    if f.status == FindingStatus::Withdrawn {
        let why = f
            .withdrawn_reason
            .as_deref()
            .map(|r| strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, r))))
            .unwrap_or_else(|| "withdrawn".to_string());
        out.push_str(&format!("STATUS\n  WITHDRAWN ({why})\n\n"));
    }

    let run_count = f
        .evidence
        .iter()
        .filter(|id| {
            ev_by_id
                .get(id.as_str())
                .is_some_and(|e| e.input.attested && e.input.grade_or_kind() == crate::event::EvidenceGrade::Run)
        })
        .count();
    out.push_str("AI DISCLOSURE\n");
    out.push_str(&format!(
        "  This finding ({}, confidence: {}) was identified with the assistance of the Ferret security analysis harness ({} attested execution evidence record(s) attached). Please review and verify reproduction steps prior to publication.\n\n",
        f.id,
        f.confidence.as_str(),
        run_count
    ));

    out.push_str("SUMMARY\n");
    out.push_str(&indent_plain(&strip_markdown(&scrub_text_and_inline_urls(scrub, &f.description)), "  "));
    out.push('\n');

    out.push_str("VERSION / TARGET\n");
    out.push_str(&format!("  Project: {project}\n"));
    if !f.target.trim().is_empty() {
        out.push_str(&format!("  Target: {}\n", strip_markdown(&one_line(&scrub.url(&f.target)))));
    }
    if let Some(ver) = non_empty(opts.version.as_deref()) {
        out.push_str(&format!("  Version / Commit: {}\n", strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, ver)))));
    }
    if let Some(ep) = non_empty(f.endpoint.as_deref()) {
        let ep_clean = strip_markdown(&one_line(&scrub.url(ep)));
        if let Some(m) = non_empty(f.method.as_deref()) {
            out.push_str(&format!("  Endpoint: {m} {ep_clean}\n"));
        } else {
            out.push_str(&format!("  Endpoint: {ep_clean}\n"));
        }
    }
    out.push('\n');

    let safe_locs = valid_locations(&f.code_locations);
    let component = primary_sink_location(&f.code_locations)
        .and_then(|loc| validate_relative_posix_path(&loc.file).ok().map(|file| (file, loc.start_line)))
        .map(|(file, line)| format!("{file}:{line}"))
        .or_else(|| non_empty(f.endpoint.as_deref()).map(|ep| strip_markdown(&one_line(&scrub.url(ep)))))
        .unwrap_or_else(|| strip_markdown(&one_line(&scrub.url(&f.target))));
    out.push_str("IMPACTED COMPONENT\n");
    out.push_str(&format!("  {component}\n\n"));

    out.push_str("ROOT CAUSE\n");
    if let Some(tech) = non_empty(f.technical_analysis.as_deref()) {
        out.push_str(&indent_plain(&strip_markdown(&scrub_text_and_inline_urls(scrub, tech)), "  "));
    } else {
        out.push_str(&indent_plain(&strip_markdown(&scrub_text_and_inline_urls(scrub, &f.description)), "  "));
    }
    for (file, loc) in &safe_locs {
        let span = if loc.end_line > loc.start_line {
            format!("{file}:{}-{}", loc.start_line, loc.end_line)
        } else {
            format!("{file}:{}", loc.start_line)
        };
        match non_empty(loc.label.as_deref()) {
            Some(lbl) => out.push_str(&format!("  Trace: {span} ({})\n", strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, lbl))))),
            None => out.push_str(&format!("  Trace: {span}\n")),
        }
        if let Some(snip) = non_empty(loc.snippet.as_deref()) {
            out.push_str(&indent_plain(&strip_code_fences(&scrub_text_and_inline_urls(scrub, snip)), "      "));
        }
    }
    out.push('\n');

    out.push_str("DETAILED REPRODUCTION STEPS\n");
    let mut wrote_steps = false;
    if let Some(desc) = non_empty(f.poc_description.as_deref()) {
        out.push_str(&indent_plain(&strip_markdown(&scrub_text_and_inline_urls(scrub, desc)), "  "));
        wrote_steps = true;
    }
    if let Some(ex) = poc_blob {
        if !ex.text.trim().is_empty() {
            out.push_str(&format!("  Reproducer ({}):\n", ex.handle));
            out.push_str(&indent_plain(&strip_code_fences(&ex.text), "      "));
            wrote_steps = true;
        } else {
            out.push_str(&format!("  Reproducer handle: {}\n", ex.handle));
            wrote_steps = true;
        }
    }
    let ev_plain = render_evidence_plain(&f.evidence, ev_by_id, scrub);
    if !ev_plain.is_empty() {
        out.push_str("  Observed:\n");
        out.push_str(&ev_plain);
        wrote_steps = true;
    }
    if !wrote_steps {
        out.push_str("  See trace in ROOT CAUSE above.\n");
    }
    out.push('\n');

    out.push_str("IMPACT\n");
    out.push_str(&indent_plain(&strip_markdown(&scrub_text_and_inline_urls(scrub, &f.impact)), "  "));
    if let Some(cwe) = non_empty(f.cwe.as_deref()) {
        out.push_str(&format!("  {cwe}.\n"));
    }
    if let Some(cve) = non_empty(f.cve.as_deref()) {
        out.push_str(&format!("  {cve}.\n"));
    }
    match (f.cvss, non_empty(f.cvss_vector.as_deref())) {
        (Some(score), Some(vec)) => {
            out.push_str(&format!("  Severity: {} (CVSS {} {vec}).\n", f.severity.as_str(), score.format_one_decimal()));
        }
        (Some(score), None) => {
            out.push_str(&format!("  Severity: {} (CVSS {}).\n", f.severity.as_str(), score.format_one_decimal()));
        }
        (None, _) => {
            out.push_str(&format!("  Severity: {}.\n", f.severity.as_str()));
        }
    }
    out.push('\n');

    out.push_str("COUNTEREVIDENCE & CONDITIONS\n");
    out.push_str(&indent_plain(&strip_markdown(&scrub_text_and_inline_urls(scrub, &f.counterevidence)), "  "));
    if let Some(assump) = non_empty(f.assumptions.as_deref()) {
        out.push_str(&format!("  Assumptions: {}\n", strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, assump)))));
    }
    out.push_str(&format!(
        "  Severity conditions: {}\n\n",
        strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, &f.severity_change_conditions)))
    ));

    out.push_str("SUGGESTED FIX\n");
    let mut wrote_fix = false;
    if let Some(rem) = non_empty(f.remediation_steps.as_deref()) {
        out.push_str(&indent_plain(&strip_markdown(&scrub_text_and_inline_urls(scrub, rem)), "  "));
        wrote_fix = true;
    }
    for (file, loc) in &safe_locs {
        let (Some(before), Some(after)) = (non_empty(loc.fix_before.as_deref()), non_empty(loc.fix_after.as_deref()))
        else {
            continue;
        };
        out.push_str(&format!("  File {}:{}\n", file, loc.start_line));
        out.push_str("    Before:\n");
        out.push_str(&indent_plain(&strip_code_fences(&scrub_text_and_inline_urls(scrub, before)), "      "));
        out.push_str("    After:\n");
        out.push_str(&indent_plain(&strip_code_fences(&scrub_text_and_inline_urls(scrub, after)), "      "));
        wrote_fix = true;
    }
    if let Some(verif) = non_empty(f.fix_verification.as_deref()) {
        out.push_str(&format!("  Verification: {}\n", strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, verif)))));
        wrote_fix = true;
    }
    if !wrote_fix {
        out.push_str("  Remediate the unsafe sink identified in ROOT CAUSE.\n");
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn render_evidence_md(ids: &[String], ev_by_id: &HashMap<&str, &Evidence>, scrub: &Scrubber<'_>) -> String {
    let mut out = String::new();
    for id in ids {
        let Some(e) = ev_by_id.get(id.as_str()) else {
            continue;
        };
        let grade = e.input.grade_or_kind().as_str();
        let tool = e.input.tool.as_deref().unwrap_or("tool");
        let handle = e
            .input
            .blob
            .as_ref()
            .map(|b| {
                let h: String = b.as_str().chars().take(16).collect();
                match e.input.lines {
                    Some((a, z)) => format!(", `out:{h}` lines {a}–{z}"),
                    None => format!(", `out:{h}`"),
                }
            })
            .unwrap_or_default();
        let note = one_line(&scrub_text_and_inline_urls(scrub, &e.input.note));
        out.push_str(&format!("- `{}` (`{grade}` via `{tool}`{handle}): {note}\n", e.id));
        if let Some(q) = non_empty(e.input.quote.as_deref()) {
            let clean_q = scrub_text_and_inline_urls(scrub, q);
            out.push_str(&fenced_block("", clean_q.trim_end()));
        }
    }
    out
}

fn render_evidence_plain(ids: &[String], ev_by_id: &HashMap<&str, &Evidence>, scrub: &Scrubber<'_>) -> String {
    let mut out = String::new();
    for id in ids {
        let Some(e) = ev_by_id.get(id.as_str()) else {
            continue;
        };
        let grade = e.input.grade_or_kind().as_str();
        let tool = e.input.tool.as_deref().unwrap_or("tool");
        let note = strip_markdown(&one_line(&scrub_text_and_inline_urls(scrub, &e.input.note)));
        out.push_str(&format!("    [{} · {grade} · {tool}] {note}\n", e.id));
        if let Some(q) = non_empty(e.input.quote.as_deref()) {
            out.push_str(&indent_plain(&strip_code_fences(&scrub_text_and_inline_urls(scrub, q)), "      "));
        }
    }
    out
}

fn valid_locations(locs: &[CodeLocation]) -> Vec<(String, &CodeLocation)> {
    locs.iter()
        .filter(|l| l.start_line >= 1)
        .filter_map(|l| validate_relative_posix_path(&l.file).ok().map(|f| (f, l)))
        .collect()
}

fn format_unified_snippet(file: &str, start_line: u32, before: &str, after: &str) -> String {
    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    let mut out = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{start_line},{} +{start_line},{} @@\n",
        before_lines.len().max(1),
        after_lines.len().max(1)
    );
    for l in before_lines {
        out.push('-');
        out.push_str(l);
        out.push('\n');
    }
    for l in after_lines {
        out.push('+');
        out.push_str(l);
        out.push('\n');
    }
    out
}

/// Emit a Markdown fenced code block whose backtick run is strictly longer than any backtick run
/// inside `body`, preventing untrusted snippets or PoC logs from breaking out of the fence.
fn fenced_block(lang: &str, body: &str) -> String {
    let mut max_ticks = 0usize;
    let mut cur = 0usize;
    for b in body.bytes() {
        if b == b'`' {
            cur += 1;
            max_ticks = max_ticks.max(cur);
        } else {
            cur = 0;
        }
    }
    let fence = "`".repeat(max_ticks.max(2) + 1);
    format!("{fence}{lang}\n{body}\n{fence}\n")
}

fn strip_code_fences(text: &str) -> String {
    let mut lines = Vec::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            continue;
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// Strip Markdown headings, bold markers, and code fences for ASF plain-text advisories.
fn strip_markdown(text: &str) -> String {
    let mut lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            continue;
        }
        let deheaded = if trimmed.starts_with('#') {
            trimmed.trim_start_matches('#').trim_start()
        } else {
            line
        };
        let clean = deheaded.replace("**", "").replace('`', "");
        lines.push(clean);
    }
    lines.join("\n")
}

fn indent_plain(text: &str, prefix: &str) -> String {
    let trimmed = text.trim_matches('\n');
    if trimmed.trim().is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for line in trimmed.lines() {
        if line.trim().is_empty() {
            out.push('\n');
        } else {
            out.push_str(prefix);
            out.push_str(line.trim_end());
            out.push('\n');
        }
    }
    out
}

fn severity_title(sev: FindingSeverity) -> &'static str {
    match sev {
        FindingSeverity::Critical => "Critical",
        FindingSeverity::High => "High",
        FindingSeverity::Medium => "Medium",
        FindingSeverity::Low => "Low",
        FindingSeverity::Info => "Informational",
    }
}

fn non_empty(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|v| !v.is_empty())
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::event::EvidenceGrade;
    use crate::ids::{CallId, SessionId};
    use crate::ledger::{Entry, EvidenceInput, EvidenceKind, LedgerOp};
    use crate::security_state::{
        CvssBreakdown, FindingConfidence, FindingInput, FindingUpdateInput, FixEffort, SecurityOp,
    };

    fn apply_sec(l: &mut LedgerState, session: &str, op: SecurityOp) {
        l.validate(&LedgerOp::Security(op.clone()), false).unwrap();
        l.apply(&Entry {
            n: l.entries + 1,
            ts_ms: 0,
            session: SessionId::from(session),
            from_user: false,
            op: LedgerOp::Security(op),
            mac: String::new(),
        });
    }

    fn demo_ledger_and_blobs(dir: &Path) -> (LedgerState, BlobStore, String, String) {
        let blobs = BlobStore::open(dir.join("blobs")).unwrap();
        let poc_ref = blobs
            .put_bytes(b"curl -sS 'https://app.example.test/api/orders/42' \\\n  -H 'Accept: application/json'\n```nested-fence```\n")
            .unwrap();
        let ev_ref = blobs.put_bytes(b"HTTP/1.1 200 OK\n{\"order_id\":42,\"owner\":\"victim\"}\n").unwrap();

        let mut l = LedgerState::default();
        l.evidence.push(Evidence {
            id: "e1".into(),
            n: 1,
            input: EvidenceInput {
                claim: "c1".into(),
                kind: EvidenceKind::Execution,
                supports: true,
                session: SessionId::from("s-lead"),
                call_id: CallId::from("call-1"),
                blob: Some(ev_ref.id.clone()),
                lines: Some((1, 2)),
                quote: Some("HTTP/1.1 200 OK\n{\"order_id\":42,\"owner\":\"victim\"}".into()),
                note: "unprivileged user fetched victim order".into(),
                attested: true,
                tool: Some("http_send".into()),
                grade: Some(EvidenceGrade::Run),
            },
        });

        let high = FindingInput {
            title: "BOLA in /api/orders/{id} allows cross-tenant order read".into(),
            description: "The order handler loads records by primary key without checking tenant ownership.".into(),
            impact: "Any authenticated user can read full order details of other tenants.".into(),
            target: "https://app.example.test".into(),
            evidence: vec!["e1".into()],
            counterevidence: "Checked router middleware; authn runs, but no tenant guard wraps `get_order`.".into(),
            confidence: FindingConfidence::High,
            confidence_rationale: None,
            severity_change_conditions: "UUIDv4 order IDs without a listing primitive would lower exploitability.".into(),
            cvss_breakdown: Some(CvssBreakdown {
                attack_vector: "N".into(),
                attack_complexity: "L".into(),
                privileges_required: "L".into(),
                user_interaction: "N".into(),
                scope: "U".into(),
                confidentiality: "H".into(),
                integrity: "N".into(),
                availability: "N".into(),
            }),
            severity: None,
            technical_analysis: Some("**Handler** `get_order` queries `orders` by `id` alone.".into()),
            remediation_steps: Some("Scope `SELECT` by `(id, tenant_id)` from the authenticated session.".into()),
            assumptions: Some("Sequential integer order IDs are exposed in invoices.".into()),
            poc_description: Some("1. Authenticate as tenant B.\n2. Request `/api/orders/42` belonging to tenant A.".into()),
            poc_handle: Some(poc_ref.handle()),
            fix_effort: Some(FixEffort::Low),
            endpoint: Some("/api/orders/42".into()),
            method: Some("GET".into()),
            cve: None,
            cwe: Some("CWE-639".into()),
            code_locations: vec![CodeLocation {
                file: "src/orders/handler.rs".into(),
                start_line: 48,
                end_line: 49,
                snippet: Some("let order = db.find_order(order_id)?;".into()),
                label: Some("Unscoped query sink".into()),
                fix_before: Some("let order = db.find_order(order_id)?;".into()),
                fix_after: Some("let order = db.find_order_for_tenant(order_id, session.tenant_id)?;".into()),
            }],
            fix_verification: Some(
                "1. Closure: query binds session.tenant_id. 2. Checked list/export handlers. 3. Own orders still load. 4. Executed integration test."
                    .into(),
            ),
            http_exchanges: vec!["ex-1".into()],
            asset: None,
            claim: None,
        };
        let high_id = high.id();
        apply_sec(&mut l, "s-lead", SecurityOp::FindingRecord { finding: Box::new(high) });

        let crit = FindingInput {
            title: "SQL Injection in /api/admin/report sort parameter".into(),
            description: "The `sort` query parameter is concatenated into `ORDER BY`.".into(),
            impact: "Unauthenticated attacker extracts arbitrary database contents.".into(),
            target: "https://app.example.test".into(),
            evidence: vec!["e1".into()],
            counterevidence: "No allowlist on `sort` column names.".into(),
            confidence: FindingConfidence::High,
            confidence_rationale: None,
            severity_change_conditions: "Admin network restriction would raise PR.".into(),
            cvss_breakdown: Some(CvssBreakdown {
                attack_vector: "N".into(),
                attack_complexity: "L".into(),
                privileges_required: "N".into(),
                user_interaction: "N".into(),
                scope: "U".into(),
                confidentiality: "H".into(),
                integrity: "H".into(),
                availability: "H".into(),
            }),
            severity: None,
            technical_analysis: None,
            remediation_steps: Some("Validate `sort` against a static column allowlist.".into()),
            assumptions: None,
            poc_description: None,
            poc_handle: None,
            fix_effort: Some(FixEffort::Trivial),
            endpoint: Some("/api/admin/report?sort=id".into()),
            method: Some("GET".into()),
            cve: None,
            cwe: Some("CWE-89".into()),
            code_locations: vec![],
            fix_verification: None,
            http_exchanges: vec![],
            asset: None,
            claim: None,
        };
        let crit_id = crit.id();
        apply_sec(&mut l, "s-lead", SecurityOp::FindingRecord { finding: Box::new(crit) });

        (l, blobs, crit_id, high_id)
    }

    #[test]
    fn ghsa_markdown_orders_findings_deterministically_filters_by_id_and_escapes_fences() {
        let dir = tempfile::tempdir().unwrap();
        let (l, blobs, crit_id, high_id) = demo_ledger_and_blobs(dir.path());

        let opts = AdvisoryOptions {
            format: AdvisoryFormat::GhsaMarkdown,
            mission_id: Some("m-demo".into()),
            project: Some("acme/shop".into()),
            version: Some("ef34aa4".into()),
            ..Default::default()
        };
        let md_all = render_advisory(&l, &blobs, &opts).unwrap();
        // Deterministic: identical across invocations, Critical before Medium/High.
        assert_eq!(md_all, render_advisory(&l, &blobs, &opts).unwrap());
        let pos_crit = md_all.find(&crit_id).unwrap();
        let pos_high = md_all.find(&high_id).unwrap();
        assert!(pos_crit < pos_high, "Critical finding must render before lower-severity finding:\n{md_all}");
        assert!(md_all.contains("### Summary") && md_all.contains("### Details") && md_all.contains("### PoC"));
        assert!(md_all.contains("### Impact") && md_all.contains("### Remediation"));
        assert!(md_all.contains("--- a/src/orders/handler.rs\n+++ b/src/orders/handler.rs"));
        // Embedded ``` inside PoC blob causes outer fence to expand to ```` so Markdown cannot break.
        assert!(md_all.contains("````\ncurl -sS"), "{md_all}");

        // Filter by unambiguous prefix of high_id renders only that finding with top-level `# `.
        let single_opts = AdvisoryOptions {
            finding_id: Some(high_id[..10].to_string()),
            ..opts
        };
        let md_one = render_advisory(&l, &blobs, &single_opts).unwrap();
        assert!(md_one.starts_with("# BOLA in /api/orders/{id}"), "{md_one}");
        assert!(!md_one.contains(&crit_id));

        // Unknown finding ID returns an actionable error sentence.
        let bad = AdvisoryOptions { finding_id: Some("fn-doesnotexist".into()), ..Default::default() };
        let err = render_advisory(&l, &blobs, &bad).unwrap_err();
        assert!(err.contains("fn-doesnotexist") && err.contains("does not exist"), "{err}");
    }

    #[test]
    fn asf_plain_emits_strict_plain_text_without_markdown_markers() {
        let dir = tempfile::tempdir().unwrap();
        let (l, blobs, _, high_id) = demo_ledger_and_blobs(dir.path());

        let opts = AdvisoryOptions {
            format: AdvisoryFormat::parse("asf").unwrap(),
            finding_id: Some(high_id),
            project: Some("Apache Superset".into()),
            version: Some("4.1.1 / commit ef34aa4".into()),
            recipient: Some("security@superset.apache.org".into()),
            ..Default::default()
        };
        let txt = render_advisory(&l, &blobs, &opts).unwrap();
        assert!(txt.starts_with("To: security@superset.apache.org\nSubject: [SECURITY] Apache Superset: BOLA"), "{txt}");
        for header in [
            "AI DISCLOSURE\n",
            "SUMMARY\n",
            "VERSION / TARGET\n",
            "IMPACTED COMPONENT\n",
            "ROOT CAUSE\n",
            "DETAILED REPRODUCTION STEPS\n",
            "IMPACT\n",
            "COUNTEREVIDENCE & CONDITIONS\n",
            "SUGGESTED FIX\n",
        ] {
            assert!(txt.contains(header), "missing section {header:?} in:\n{txt}");
        }
        // Strictly plain text: zero Markdown headings, bold markers, or code fences!
        assert!(!txt.contains("###"), "Markdown heading leaked into ASF plain text:\n{txt}");
        assert!(!txt.contains("**"), "Markdown bold leaked into ASF plain text:\n{txt}");
        assert!(!txt.contains("```"), "Code fence leaked into ASF plain text:\n{txt}");
        assert!(txt.contains("src/orders/handler.rs:48"), "{txt}");
        assert!(txt.contains("CWE-639."), "{txt}");
    }

    #[test]
    fn advisory_scrubs_secrets_across_prose_urls_diffs_evidence_and_poc_blobs_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(dir.path().join("blobs")).unwrap();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let ghp = "ghp_1234567890abcdefghij1234567890abcd";
        let sk = "sk-proj-abc123def456ghi789jkl012";
        let extra = "custom-mission-token-xyz987";

        let poc_blob = blobs
            .put_bytes(
                format!(
                    "curl -H 'Authorization: Bearer {jwt}' -H 'Cookie: sid=live-cookie-secret' 'https://api.example.test/me?api_key=query-key-777' # {extra}\n"
                )
                .as_bytes(),
            )
            .unwrap();

        let mut l = LedgerState::default();
        l.evidence.push(Evidence {
            id: "e1".into(),
            n: 1,
            input: EvidenceInput {
                claim: "c1".into(),
                kind: EvidenceKind::Execution,
                supports: true,
                session: SessionId::from("s-lead"),
                call_id: CallId::from("call-1"),
                blob: Some(poc_blob.id.clone()),
                lines: Some((1, 1)),
                quote: Some(format!("X-Api-Key: inline-header-secret and {ghp}")),
                note: format!("observed token {extra}"),
                attested: true,
                tool: Some("bash".into()),
                grade: Some(EvidenceGrade::Run),
            },
        });

        let finding = FindingInput {
            title: "Admin endpoint leaks credentials".into(),
            description: format!("Response returned {jwt} and {extra}."),
            impact: format!("Attacker reuses {ghp}."),
            target: "https://admin:urlpassword@api.example.test".into(),
            evidence: vec!["e1".into()],
            counterevidence: "Verified with low-priv session.".into(),
            confidence: FindingConfidence::High,
            confidence_rationale: None,
            severity_change_conditions: "None.".into(),
            cvss_breakdown: None,
            severity: Some(FindingSeverity::Critical),
            technical_analysis: Some(format!("Hardcoded `{sk}` in handler.")),
            remediation_steps: Some("Remove hardcoded secret.".into()),
            assumptions: None,
            poc_description: Some(format!("Send Authorization: Bearer {jwt}")),
            poc_handle: Some(poc_blob.handle()),
            fix_effort: Some(FixEffort::Trivial),
            endpoint: Some("/api/me?access_token=ep-query-secret".into()),
            method: Some("GET".into()),
            cve: None,
            cwe: Some("CWE-200".into()),
            code_locations: vec![CodeLocation {
                file: "src/me.py".into(),
                start_line: 5,
                end_line: 5,
                snippet: Some(format!("KEY = \"{sk}\"")),
                label: Some("secret sink".into()),
                fix_before: Some(format!("KEY = \"{sk}\"")),
                fix_after: Some("KEY = os.environ[\"KEY\"]".into()),
            }],
            fix_verification: Some("1. Closure: env var read. 2. No other keys. 3. Tested. 4. Executed.".into()),
            http_exchanges: vec![],
            asset: None,
            claim: None,
        };
        let fid = finding.id();
        apply_sec(&mut l, "s-lead", SecurityOp::FindingRecord { finding: Box::new(finding) });

        for format in [AdvisoryFormat::GhsaMarkdown, AdvisoryFormat::AsfPlain] {
            let opts = AdvisoryOptions {
                format,
                extra_secrets: vec![extra.to_string()],
                ..Default::default()
            };
            assert!(opts.sanitize);
            let out = render_advisory(&l, &blobs, &opts).unwrap();
            for secret in [
                jwt,
                ghp,
                sk,
                extra,
                "live-cookie-secret",
                "query-key-777",
                "inline-header-secret",
                "urlpassword",
                "ep-query-secret",
            ] {
                assert!(
                    !out.contains(secret),
                    "secret `{secret}` leaked into {:?} advisory:\n{out}",
                    format
                );
            }
            assert!(out.contains("[redacted]"), "{out}");
        }

        // Opt-out (`sanitize: false`) preserves raw secrets when explicitly requested.
        let raw_out = render_advisory(
            &l,
            &blobs,
            &AdvisoryOptions { sanitize: false, extra_secrets: vec![extra.into()], ..Default::default() },
        )
        .unwrap();
        assert!(raw_out.contains(jwt) && raw_out.contains(extra));

        // Withdrawing the sole finding renders the clean empty-state advisory when finding_id is None,
        // and still renders with a WITHDRAWN banner when explicitly requested by finding_id.
        apply_sec(
            &mut l,
            "s-lead",
            SecurityOp::FindingUpdate {
                update: Box::new(FindingUpdateInput {
                    id: fid.clone(),
                    update_reason: "retracted".into(),
                    title: None,
                    description: None,
                    impact: None,
                    target: None,
                    evidence: vec![],
                    counterevidence: None,
                    confidence: None,
                    confidence_rationale: None,
                    severity_change_conditions: None,
                    cvss_breakdown: None,
                    severity: None,
                    technical_analysis: None,
                    remediation_steps: None,
                    assumptions: None,
                    poc_description: None,
                    poc_handle: None,
                    fix_effort: None,
                    endpoint: None,
                    method: None,
                    cve: None,
                    cwe: None,
                    code_locations: None,
                    fix_verification: None,
                    http_exchanges: vec![],
                    status: Some(FindingStatus::Withdrawn),
                    withdrawn_reason: Some("test fixture only".into()),
                }),
            },
        );
        let empty_md = render_advisory(&l, &blobs, &AdvisoryOptions::default()).unwrap();
        assert!(empty_md.contains("No active security findings recorded."));
        let explicit_withdrawn = render_advisory(
            &l,
            &blobs,
            &AdvisoryOptions { finding_id: Some(fid), ..Default::default() },
        )
        .unwrap();
        assert!(explicit_withdrawn.contains("WITHDRAWN"));
    }

    #[test]
    fn multibyte_utf8_abutting_urls_and_non_ascii_blob_ids_never_panic_and_scrub_every_field() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(dir.path().join("blobs")).unwrap();
        let poc_blob = blobs
            .put_bytes(
                "—https://u1:pw_emdash@api.example.test/p?api_key=key_emdash\n“http://api.example.test/q?token=tok_smartquote”\n→https://api.example.test/r?secret=sec_arrow—done\n中文https://api.example.test/s?access_token=tok_cjk\n"
                    .as_bytes(),
            )
            .unwrap();

        let mut l = LedgerState::default();
        l.evidence.push(Evidence {
            id: "e1".into(),
            n: 1,
            input: EvidenceInput {
                claim: "c1".into(),
                kind: EvidenceKind::Execution,
                supports: true,
                session: SessionId::from("s-lead"),
                call_id: CallId::from("call-1"),
                // Deserialized non-ASCII BlobId of > 16 bytes to verify char-boundary-safe handle truncation.
                blob: Some(crate::ids::BlobId::from("αβγδεζηθικλμνξοπρστ")),
                lines: Some((1, 2)),
                quote: Some("Observed —https://u2:pw_quote@api.example.test/cb?api_key=key_quote”".into()),
                note: "•https://api.example.test/note?token=tok_note".into(),
                attested: true,
                tool: Some("http_send".into()),
                grade: Some(EvidenceGrade::Run),
            },
        });

        let finding = FindingInput {
            title: "Redirect leak —https://api.example.test/login?token=tok_title".into(),
            description: "Flow: “http://api.example.test/step1?api_key=key_desc” →https://api.example.test/step2?secret=sec_desc".into(),
            impact: "Exposes —https://u3:pw_impact@api.example.test/admin?access_token=tok_impact".into(),
            target: "https://api.example.test".into(),
            evidence: vec!["e1".into()],
            counterevidence: "Checked —https://api.example.test/guard?api_key=key_counter".into(),
            confidence: FindingConfidence::Medium,
            confidence_rationale: Some("Partial trace →https://api.example.test/rat?token=tok_rat".into()),
            severity_change_conditions: "Unless —https://api.example.test/cond?secret=sec_cond is blocked.".into(),
            cvss_breakdown: None,
            severity: Some(FindingSeverity::High),
            technical_analysis: Some("Sink at “https://api.example.test/tech?api_key=key_tech”.".into()),
            remediation_steps: Some("Strip query params on →https://api.example.test/rem?token=tok_rem.".into()),
            assumptions: Some("Reachable via —https://api.example.test/assump?secret=sec_assump.".into()),
            poc_description: Some("1. Request “http://api.example.test/poc?api_key=key_pocdesc”".into()),
            poc_handle: Some(poc_blob.handle()),
            fix_effort: Some(FixEffort::Low),
            endpoint: Some("/login".into()),
            method: Some("GET".into()),
            cve: None,
            cwe: Some("CWE-601".into()),
            code_locations: vec![CodeLocation {
                file: "src/redirect.rs".into(),
                start_line: 12,
                end_line: 12,
                snippet: Some("// —https://api.example.test/snip?api_key=key_snip".into()),
                label: Some("sink —https://api.example.test/lbl?token=tok_lbl".into()),
                fix_before: Some("let u = \"—https://api.example.test/fb?api_key=key_fb\";".into()),
                fix_after: Some("let u = \"→https://api.example.test/fa?token=tok_fa\";".into()),
            }],
            fix_verification: Some("Verified —https://api.example.test/verif?secret=sec_verif.".into()),
            http_exchanges: vec![],
            asset: None,
            claim: None,
        };
        apply_sec(&mut l, "s-lead", SecurityOp::FindingRecord { finding: Box::new(finding) });

        for format in [AdvisoryFormat::GhsaMarkdown, AdvisoryFormat::AsfPlain] {
            let out = render_advisory(&l, &blobs, &AdvisoryOptions { format, ..Default::default() }).unwrap();
            for leaked in [
                "pw_emdash",
                "key_emdash",
                "tok_smartquote",
                "sec_arrow",
                "tok_cjk",
                "pw_quote",
                "key_quote",
                "tok_note",
                "tok_title",
                "key_desc",
                "sec_desc",
                "pw_impact",
                "tok_impact",
                "key_counter",
                "tok_rat",
                "sec_cond",
                "key_tech",
                "tok_rem",
                "sec_assump",
                "key_pocdesc",
                "key_snip",
                "tok_lbl",
                "key_fb",
                "tok_fa",
                "sec_verif",
            ] {
                assert!(
                    !out.contains(leaked),
                    "secret `{leaked}` leaked in {:?} with multi-byte prefix:\n{out}",
                    format
                );
            }
        }
    }
}
