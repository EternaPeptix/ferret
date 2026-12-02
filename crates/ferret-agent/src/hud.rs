//! The harness-state block: what the model is told, fresh at every step, about where things stand.
//!
//! CONTRACT.
//! The block states facts the harness holds and instructions that follow from them. It carries no
//! advisory guess: a repeat is listed only when the call and its result were the same, byte for byte
//! (a "possibly similar outcome" line competes with the exact signals and was removed).
//!
//! The block is the last message of each request and is not part of the stored prefix, so it can
//! change freely. It carries what a model otherwise loses track of over a long session: the mission
//! state, what it has not looked at, what is running. It never mentions context size, message
//! counts, or how long the session has run — those are not the model's concern (DESIGN §2.2). A
//! budget is not shown as a running count either (a rising number reads as pressure); the model is
//! given one late heads-up when its step or time budget is nearly used, and the harness enforces the
//! limit regardless.
//!
//! `render(input)` is pure and deterministic. Output, sections in this order, each omitted when it
//! has nothing to show, separated by one blank line:
//!
//! ```text
//! Now: 2026-11-11 21:40 UTC
//!
//! Mission state (from the ledger — the ledger tools change it):
//! {LedgerState::brief(&input.brief)}
//!
//! Where the work stands:
//! - Established: 2 (c1, c3); latest c3: the parser drops the last token
//! - Ruled out with evidence: 1 (c2)
//! - Set aside without evidence: 1 (x1) — set aside is not refuted; a different attempt can reopen it
//! - Open leads: 2 (p2, c4)
//! - Surfaces: 1 of 3 closed; untested: as-1, as-2
//! - Attempts run in this session: 7; ruled out with evidence: 1. A failed attempt rules out that attempt, not the approach.
//!
//! Outputs you have not fully looked at ({n}):
//! - out:7f3a9c1e (bash): 18412 lines, 17612 never shown — lines 401-18012
//!
//! Repeated calls ({n}) — the result will not change; do something different:
//! - bash {"command":"ls"} — 4 times, same result
//!
//! Out of date ({n}):
//! - src/a.rs changed after you last read it — read it again before relying on what you saw
//! - src/a.rs changed after you ran `cargo test -p x` — run it again before relying on its result
//!
//! Running ({n}):
//! - job j3 `cargo build --release` — 4 min, 220 lines so far
//! - agent s-01jabc (worker) "Find the callers of parse()" — step 12
//!
//! Waiting on the operator ({n}):
//! - q2: Which branch should this target?
//!
//! Heads-up: this session's budget is nearly used. …   (only in the last stretch of the budget)
//! ```
//!
//! Details:
//! - `Now`: `input.now_ms` as UTC, minute precision (implement the civil-date arithmetic here; no
//!   date crate).
//! - `brief_opts(tools)`: `BriefOpts::default()` when `tools` holds `ledger` (the capped lists' elision
//!   lines send the model there), else `BriefOpts::uncapped()`: a role that cannot read the ledger
//!   (the ctf and redteam roles) is shown every item, as before the caps. The session passes the role's
//!   tools, for the HUD and for the re-weave and fresh-start briefs alike.
//! - Mission state: only when `input.ledger` is `Some` and the brief is non-empty. Followed, when
//!   `input.ledger_skipped` is `n > 0`, by its own line `{n} ledger entries written by a newer ferret are
//!   not shown` (`1 ledger entry … is not shown`): the ledger as read lacks entries this build cannot parse.
//! - Finish: a line of its own after the mission state, in a lead only (`!input.is_child`): a steady
//!   instruction with no count (`texts::finish_status_line`). With *open* meaning a goal is set, its
//!   goal-met claim is not concluded and the operator has not released the mission, and *objection*
//!   meaning an objection of a finish verifier is an open obligation and the operator has not released:
//!   `Finish: the goal is open. Answer each open objection …, conclude …, then finish.` with both (the
//!   state after a fresh start: the check reopened the goal), `Finish: the check raised an objection. …`
//!   with an objection alone, `Finish: conclude the goal first — …` when open alone. None of them says
//!   that a finish was made or rejected. The goal status itself is a line of the mission state.
//! - Where the work stands: `frontier::render` of the frontier of the ledger (`frontier::frontier(ledger,
//!   now_ms)` with `attempts_run` taken from `input.records`), right after the mission state and before the
//!   security sections; shown to leads and children alike (a child reads the shared mission ledger). Omitted
//!   when it has nothing to show. Security records appear by id only, never by their free-form text. See
//!   the `frontier` module for the lines.
//! - Typed security state: bounded mandatory coverage, unacknowledged routes unlocked by currently
//!   live credentials/footholds and attempt counts. Render only record IDs
//!   and counts, never locators, principals, secrets, free-form attempt text or conditions.
//!   Route notices persist until an explicit `security_record` revisit_acknowledge; rendering writes
//!   nothing.
//! - Not looked at: `observe::unviewed(records, input.unviewed_min_lines)`; gaps as `a-b` joined by
//!   `, `, at most 4 gaps then `, …`.
//! - Repeated: `observe::repetitions(records, 3)`.
//! - Failing tool streak: when the trailing `ToolResult` records end with `>= 4` consecutive
//!   `Error | Invalid | Denied | Timeout` results for the same tool name, emit `Failing tool streak (1)
//!   — read the refusal and change arguments or tool:` with `- {tool} — {n} consecutive non-ok calls
//!   (latest: {status})`. Clears as soon as any call succeeds (`Ok`), is `Interrupted`, or uses a
//!   different tool.
//! - Out of date: `observe::stale(records)`. For `ExecBeforeWrite` the command shown is the `command`
//!   argument of the `tool_call` at `Stale::seq` (first line, cut to 80 chars with `…`), or the tool
//!   name when it has none. Entries are de-duplicated by (kind, path, command) keeping the newest,
//!   and a `ReadBeforeWrite` is dropped when a later successful read of the same path exists.
//! - Running: `input.jobs` then `input.children`, in the order given. Job age in whole minutes
//!   (`<1 min` below one).
//! - Waiting on the operator: ledger questions with no answer (id and text), only when
//!   `input.ledger` is `Some`.
//! - Budget: nothing while the budget has room. In the last `BUDGET_WARN_PCT`% of either the step or
//!   the minute allowance, one heads-up with no number (`this assignment's` for a child, `this session's`
//!   for a root), telling the model to wrap up without rushing. `step` and `started_ms` count from
//!   where the budget was granted: the session's start, or the turn that gave a root a fresh one.
//! - Every list shows at most `MAX_ITEMS` entries, then `- (+{k} more)`. Every entry is one line,
//!   cut to `MAX_LINE` characters with `…`; newlines inside values are replaced by spaces.
//! - When nothing at all would be shown except `Now`, the output is just the `Now` line.
//!
//! Tests required: each section alone and all together (compare against exact expected text); empty
//! input; caps and `(+k more)`; line cutting on multi-byte text; date rendering for several instants
//! (epoch, a leap day, end of year); child budget variants and floor at 0; stale de-duplication and
//! the re-read rule; determinism.

use crate::{frontier, texts};
use ferret_core::event::{
    Budget, Event, Record, Termination, ToolClass, ToolResult, ToolStatus, META_EXIT_CODE, META_PATH, META_SIGNAL,
};
use ferret_core::file_coverage;
use ferret_core::ids::CallId;
use ferret_core::ledger::{BriefOpts, LedgerState, ObligationKind};
use ferret_core::observe::{self, StaleKind};
use ferret_core::security_state::{SecurityState, StaleControl};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

pub const MAX_ITEMS: usize = 8;
pub const MAX_LINE: usize = 240;
pub const NON_OK_STREAK_MIN: usize = 4;
const RECENT_FILES_LIMIT: usize = 5;
const RECENT_COMMANDS_LIMIT: usize = 3;

/// A background job as the block shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HudJob {
    pub id: String,
    pub command: String,
    pub started_ms: u64,
    pub lines: u64,
}

/// A running child agent as the block shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HudChild {
    pub id: String,
    pub role: String,
    pub title: String,
    pub step: u32,
}

/// Neutral, advice-free runtime meter shown only when `context_meter` is explicitly enabled on the
/// model profile or role (ephemeral `<harness-state>` tail; zero KV prefix impact).
#[derive(Clone, Debug, PartialEq)]
pub struct HudMeter {
    /// Completed step requests in this session.
    pub step: u32,
    /// Current request context size in tokens (measured when available, else estimated).
    pub context_tokens: u64,
    /// Compaction threshold (`compact_at`) or known model window, when available.
    pub context_limit: Option<u64>,
    /// Cumulative prompt tokens across requests in this session.
    pub total_prompt_tokens: u64,
    /// Cumulative cached prompt tokens across requests in this session.
    pub total_cached_tokens: u64,
    /// Cumulative completion tokens across requests in this session.
    pub total_completion_tokens: u64,
    /// Active elapsed session time in milliseconds.
    pub elapsed_ms: u64,
    /// Cumulative USD cost when pricing is configured on the model profile; `None` otherwise.
    pub cost_usd: Option<f64>,
}

pub struct HudInput<'a> {
    pub now_ms: u64,
    pub records: &'a [Record],
    pub ledger: Option<&'a LedgerState>,
    /// Entries of the ledger written by a newer ferret, which `ledger` leaves out.
    pub ledger_skipped: u64,
    pub brief: BriefOpts,
    pub unviewed_min_lines: u64,
    pub jobs: &'a [HudJob],
    pub children: &'a [HudChild],
    pub is_child: bool,
    pub step: u32,
    pub started_ms: u64,
    pub budget: Budget,
    /// The session's `finish` waits for a conclusion of the goal-met claim (an explicit-termination role that
    /// has `conclude`); only then is the state of that claim said.
    pub finish_gated: bool,
    /// The role's pack is solvable: the finish line never offers a conclusion of `unreachable`.
    pub solvable: bool,
    /// Pre-computed stale `ruled_out` controls whose backing workspace file changed or disappeared.
    pub stale_controls: &'a [StaleControl],
    /// Optional neutral meter line (off by default; enabled via `context_meter = true`).
    pub meter: Option<HudMeter>,
}

/// The brief options for a reader holding `tools`: the capped defaults when it can call `ledger` to read
/// what an elision line hides, else every item.
pub fn brief_opts(tools: &[String]) -> BriefOpts {
    if tools.iter().any(|t| t == "ledger") {
        BriefOpts::default()
    } else {
        BriefOpts::uncapped()
    }
}

fn format_compact_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{}k", n / 1_000)
    } else {
        n.to_string()
    }
}

fn format_elapsed(ms: u64) -> String {
    let secs = ms / 1_000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else {
        let h = secs / 3_600;
        let m = (secs % 3_600) / 60;
        format!("{h}h{m:02}m")
    }
}

/// Format a strictly factual, advice-free runtime meter line.
pub fn format_meter(m: &HudMeter) -> String {
    let ctx = match m.context_limit.and_then(|l| m.context_tokens.saturating_mul(100).checked_div(l).map(|p| (l, p))) {
        Some((limit, pct)) => {
            format!("ctx {} / {} ({pct}%)", format_compact_tokens(m.context_tokens), format_compact_tokens(limit))
        }
        None => format!("ctx {}", format_compact_tokens(m.context_tokens)),
    };
    let totals = match m.total_cached_tokens.min(m.total_prompt_tokens).saturating_mul(100).checked_div(m.total_prompt_tokens) {
        Some(cached_pct) => format!(
            "total in {} ({cached_pct}% cached) out {}",
            format_compact_tokens(m.total_prompt_tokens),
            format_compact_tokens(m.total_completion_tokens)
        ),
        None => format!("total in 0 out {}", format_compact_tokens(m.total_completion_tokens)),
    };
    let mut line = format!("Meter: step {} · {ctx} · {totals} · {}", m.step, format_elapsed(m.elapsed_ms));
    if let Some(usd) = m.cost_usd.filter(|v| v.is_finite() && *v >= 0.0) {
        line.push_str(&format!(" · ${usd:.2}"));
    }
    line
}

pub fn render(input: &HudInput<'_>) -> String {
    let mut head = format!("Now: {}", format_utc(input.now_ms));
    if let Some(meter) = &input.meter {
        head.push('\n');
        head.push_str(&format_meter(meter));
    }
    let mut sections: Vec<String> = vec![head];

    if let Some(ledger) = input.ledger {
        let brief = ledger.brief(&input.brief);
        if !brief.trim().is_empty() {
            sections
                .push(format!("Mission state (from the ledger — the ledger tools change it):\n{}", brief.trim_end()));
        }
        let mut f = frontier::frontier_with_stale(ledger, input.now_ms, input.stale_controls);
        f.attempts_run = frontier::attempts_run(input.records);
        if let Some(block) = frontier::render(&f) {
            sections.push(block);
        }
        security_sections(&mut sections, &ledger.security, input.now_ms, input.stale_controls);
        if !input.is_child {
            if let Some(line) = finish_line(ledger, input.finish_gated, input.solvable) {
                sections.push(line);
            }
        }
        if input.ledger_skipped > 0 {
            let n = input.ledger_skipped;
            sections.push(if n == 1 {
                "1 ledger entry written by a newer ferret is not shown".to_string()
            } else {
                format!("{n} ledger entries written by a newer ferret are not shown")
            });
        }
    }

    if let Some(line) = source_coverage_line(input) {
        sections.push(line);
    }

    let unviewed: Vec<String> = observe::unviewed(input.records, input.unviewed_min_lines)
        .iter()
        .map(|u| {
            let mut gaps: Vec<String> = u.gaps.iter().take(4).map(|(a, b)| format!("{a}-{b}")).collect();
            if u.gaps.len() > 4 {
                gaps.push("…".to_string());
            }
            format!(
                "- {} ({}): {} lines, {} never shown — lines {}",
                u.handle,
                u.tool,
                u.total_lines,
                u.unseen_lines,
                gaps.join(", ")
            )
        })
        .collect();
    push_list(&mut sections, "Outputs you have not fully looked at", "", unviewed);

    let repeated: Vec<String> = observe::repetitions(input.records, 3)
        .iter()
        .map(|r| format!("- {} {} — {} times, same result", r.tool, r.args, r.count))
        .collect();
    push_list(&mut sections, "Repeated calls", " — the result will not change; do something different", repeated);

    if let Some(streak) = trailing_non_ok_streak(input.records) {
        push_list(
            &mut sections,
            "Failing tool streak",
            " — read the refusal and change arguments or tool",
            vec![streak],
        );
    }

    push_list(&mut sections, "Out of date", "", stale_lines(input.records));

    let mut running: Vec<String> = Vec::new();
    for j in input.jobs {
        let minutes = input.now_ms.saturating_sub(j.started_ms) / 60_000;
        let age = if minutes < 1 { "<1 min".to_string() } else { format!("{minutes} min") };
        running.push(format!("- job {} `{}` — {}, {} lines so far", j.id, j.command, age, j.lines));
    }
    for c in input.children {
        running.push(format!("- agent {} ({}) \"{}\" — step {}", c.id, c.role, c.title, c.step));
    }
    push_list(&mut sections, "Running", "", running);

    if let Some(ledger) = input.ledger {
        let waiting: Vec<String> =
            ledger.questions.iter().filter(|q| q.answer.is_none()).map(|q| format!("- {}: {}", q.id, q.text)).collect();
        push_list(&mut sections, "Waiting on the operator", "", waiting);
    }

    if budget_nearly_used(input.step, input.started_ms, input.now_ms, &input.budget) {
        sections.push(texts::budget_nearly_used(input.is_child).to_string());
    }

    sections.join("\n\n")
}

/// A compact index, not a copy of the security ledger: credentials and free-form observations can
/// contain secrets. Explicit queries supply details only when the agent actually needs them.
fn security_sections(sections: &mut Vec<String>, state: &SecurityState, now_ms: u64, stale_controls: &[StaleControl]) {
    let mandatory = state
        .mandatory_open()
        .into_iter()
        .map(|id| format!("- {id}: untested; record attested coverage or defer with a reason"))
        .collect();
    push_list(sections, "Mandatory security coverage", "", mandatory);
    let follow_ups: Vec<String> = state
        .surface_coverage_follow_ups()
        .into_iter()
        .map(|c| {
            let short_id: String = c.id.chars().take(12).collect();
            let gap = c.reason.as_deref().unwrap_or("open proof gap");
            format!("- {short_id} ({} / {}): {gap} — update with security_record coverage_update", c.surface, c.risk_area)
        })
        .collect();
    push_list(sections, "Open surface coverage follow-ups", "", follow_ups);
    if !stale_controls.is_empty() {
        let stale_items: Vec<String> = stale_controls
            .iter()
            .map(|s| {
                let short_id: String = s.coverage_id.chars().take(12).collect();
                format!(
                    "- {short_id} ({}): backing file {} — inspect security_query view: stale and re-verify",
                    s.file_path,
                    s.reason.as_str()
                )
            })
            .collect();
        push_list(sections, "Stale ruled-out controls", "", stale_items);
    }
    let active_findings = state.active_findings();
    if !active_findings.is_empty() {
        let items = active_findings
            .into_iter()
            .map(|f| {
                let short_id: String = f.id.chars().take(12).collect();
                let score = f
                    .cvss
                    .map(|s| format!(" CVSS {}", s.format_one_decimal()))
                    .unwrap_or_default();
                format!(
                    "- {short_id} [{}{score}, confidence: {}, {}]: {}",
                    f.severity.as_str(),
                    f.confidence.as_str(),
                    f.verification_status.as_str(),
                    f.title
                )
            })
            .collect();
        push_list(sections, "Recorded security findings", "", items);
    }
    let refuted = state.refuted_findings();
    if !refuted.is_empty() {
        let items = refuted
            .into_iter()
            .map(|f| {
                let short_id: String = f.id.chars().take(12).collect();
                format!("- {short_id}: refuted by verifier — inspect security_query view: findings and address objections or withdraw")
            })
            .collect();
        push_list(sections, "Refuted security findings", "", items);
    }
    let unlocked = state.newly_unlocked_at(now_ms).into_iter()
        .map(|id| format!("- {id}: prerequisites available; inspect the route, then acknowledge with security_record revisit_acknowledge"))
        .collect();
    push_list(sections, "Routes to revisit", " — unverified opportunities, not established access", unlocked);
    let attempts = state.vector_attempts.values().fold(0usize, |n, v| n.saturating_add(v.len()));
    let crash_attempts = state.crashes.values().fold(0usize, |n, c| n.saturating_add(c.attempts.len()));
    if attempts > 0 || !state.crashes.is_empty() {
        sections.push(format!("Security attempts: {} vector groups, {attempts} retained attempts; {} distinct crash signatures, {crash_attempts} retained crash attempts. Query typed state before repeating a vector.", state.vector_attempts.len(), state.crashes.len()));
    }
}

fn is_security_audit_pack(pack: &str) -> bool {
    matches!(pack, "vr" | "webapp" | "redteam" | "ctf" | "ctf-generalist")
}

fn has_active_security_state(state: &SecurityState) -> bool {
    !state.assets.is_empty()
        || !state.surface_coverage.is_empty()
        || !state.findings.is_empty()
        || !state.credentials.is_empty()
        || !state.footholds.is_empty()
        || !state.vector_attempts.is_empty()
        || !state.crashes.is_empty()
}

/// Concise factual workspace source-file coverage line for active security/audit sessions.
/// Never shown for trivial chat sessions, non-security sessions without security state, or empty workspaces.
fn source_coverage_line(input: &HudInput<'_>) -> Option<String> {
    let start = input.records.iter().find_map(|r| match &r.event {
        Event::SessionStart(s) => Some(s),
        _ => None,
    })?;
    if start.termination == Termination::Free || start.role == "chat" {
        return None;
    }
    let workspace = start.workspace.trim();
    if workspace.is_empty() {
        return None;
    }
    let security_pack = is_security_audit_pack(&start.pack)
        || start
            .tools
            .iter()
            .any(|t| matches!(t.name.as_str(), "security_record" | "security_query" | "security_ingest"));
    let security_ledger = input.ledger.is_some_and(|l| has_active_security_state(&l.security));
    if !security_pack && !security_ledger {
        return None;
    }
    file_coverage::analyze_workspace_coverage(Path::new(workspace), input.records).hud_line()
}

/// The last `BUDGET_WARN_PCT`% of the step or the minute allowance, whichever is reached first. The
/// budget is enforced by the runtime, not here; this only decides the one late heads-up.
const BUDGET_WARN_PCT: u64 = 85;
fn budget_nearly_used(step: u32, started_ms: u64, now_ms: u64, budget: &Budget) -> bool {
    let step_near = budget.max_steps.is_some_and(|m| u64::from(step) * 100 >= u64::from(m) * BUDGET_WARN_PCT);
    let min_near = budget.max_minutes.is_some_and(|m| {
        let elapsed = now_ms.saturating_sub(started_ms) / 60_000;
        elapsed * 100 >= u64::from(m) * BUDGET_WARN_PCT
    });
    step_near || min_near
}

/// The steady finish line, from the ledger, with no count (a rising tally reads as pressure): which
/// line, by whether an objection of a verifier is open and whether the goal claim is open, neither
/// counting once the operator has released (see the contract); `None` when finish is not held.
fn finish_line(ledger: &LedgerState, gated: bool, solvable: bool) -> Option<String> {
    let objection_open = ledger.release.is_none()
        && ledger.obligations.iter().any(|o| o.outcome.is_none() && o.kind == ObligationKind::Objection);
    texts::finish_status_line(gated && crate::gate::goal_unconcluded(ledger), objection_open, solvable)
}

/// One section: `{title} ({n}){suffix}:` and its entries, capped at `MAX_ITEMS`. Omitted when empty.
fn push_list(sections: &mut Vec<String>, title: &str, suffix: &str, entries: Vec<String>) {
    if entries.is_empty() {
        return;
    }
    let total = entries.len();
    let mut out = format!("{title} ({total}){suffix}:");
    for e in entries.iter().take(MAX_ITEMS) {
        out.push('\n');
        out.push_str(&one_line(e));
    }
    if total > MAX_ITEMS {
        out.push_str(&format!("\n- (+{} more)", total.saturating_sub(MAX_ITEMS)));
    }
    sections.push(out);
}

/// `s` on one line, cut to `MAX_LINE` characters with a trailing `…`.
pub(crate) fn one_line(s: &str) -> String {
    let flat: String = s.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect();
    cut(&flat, MAX_LINE)
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Deterministic trailing streak warning when the latest `>= NON_OK_STREAK_MIN` `ToolResult` records
/// all called the same tool and returned `Error | Invalid | Denied | Timeout`.
fn trailing_non_ok_streak(records: &[Record]) -> Option<String> {
    let is_streak_fail = |s: ToolStatus| {
        matches!(s, ToolStatus::Error | ToolStatus::Invalid | ToolStatus::Denied | ToolStatus::Timeout)
    };
    let mut results = records.iter().rev().filter_map(|r| match &r.event {
        Event::ToolResult(t) => Some(t),
        _ => None,
    });
    let latest = results.next()?;
    if !is_streak_fail(latest.status) {
        return None;
    }
    let tool = latest.name.as_str();
    let latest_word = match latest.status {
        ToolStatus::Error => "error",
        ToolStatus::Invalid => "invalid",
        ToolStatus::Denied => "denied",
        ToolStatus::Timeout => "timeout",
        ToolStatus::Ok | ToolStatus::Interrupted => return None,
    };
    let mut count = 1usize;
    for prev in results {
        if prev.name == tool && is_streak_fail(prev.status) {
            count = count.saturating_add(1);
        } else {
            break;
        }
    }
    (count >= NON_OK_STREAK_MIN).then(|| format!("- {tool} — {count} consecutive non-ok calls (latest: {latest_word})"))
}

/// The "Out of date" entries: de-duplicated by (kind, path, command), newest kept, and a stale read
/// dropped when a later successful read of the same path exists.
fn stale_lines(records: &[Record]) -> Vec<String> {
    struct Item {
        kind: StaleKind,
        path: String,
        command: String,
        seq: u64,
    }
    let mut items: Vec<Item> = Vec::new();
    for s in observe::stale(records) {
        let command = match s.kind {
            StaleKind::ReadBeforeWrite => {
                let reread = records.iter().any(|r| match &r.event {
                    Event::ToolResult(t) => {
                        r.seq > s.seq
                            && t.class == ToolClass::Read
                            && t.status == ToolStatus::Ok
                            && t.meta.get(META_PATH).and_then(Value::as_str) == Some(s.path.as_str())
                    }
                    _ => false,
                });
                if reread {
                    continue;
                }
                String::new()
            }
            StaleKind::ExecBeforeWrite => exec_command(records, s.seq),
        };
        match items.iter_mut().find(|i| i.kind == s.kind && i.path == s.path && i.command == command) {
            Some(existing) => existing.seq = existing.seq.max(s.seq),
            None => items.push(Item { kind: s.kind, path: s.path.clone(), command, seq: s.seq }),
        }
    }
    items.sort_by_key(|i| i.seq);
    items
        .iter()
        .map(|i| match i.kind {
            StaleKind::ReadBeforeWrite => {
                format!("- {} changed after you last read it — read it again before relying on what you saw", i.path)
            }
            StaleKind::ExecBeforeWrite => format!(
                "- {} changed after you ran `{}` — run it again before relying on its result",
                i.path, i.command
            ),
        })
        .collect()
}

/// What to call the run whose result is at `seq`: the first line of the `command` argument of its
/// call (cut to 80 characters), or the tool name when the call has none.
fn exec_command(records: &[Record], seq: u64) -> String {
    let Some(rec) = records.iter().find(|r| r.seq == seq) else { return String::new() };
    let (call_id, name) = match &rec.event {
        Event::ToolResult(t) => (&t.call_id, t.name.as_str()),
        Event::ToolCall(c) => (&c.call_id, c.name.as_str()),
        _ => return String::new(),
    };
    call_command(records, call_id, name)
}

fn call_command(records: &[Record], call_id: &CallId, fallback: &str) -> String {
    let command = records.iter().find_map(|r| match &r.event {
        Event::ToolCall(c) if &c.call_id == call_id => {
            c.args.get("command").or_else(|| c.args.get("cmd")).and_then(Value::as_str).map(str::to_string)
        }
        _ => None,
    });
    match command {
        Some(c) => {
            let first = c.lines().next().unwrap_or("").trim();
            if first.is_empty() {
                fallback.to_string()
            } else {
                cut(first, 80)
            }
        }
        None => fallback.to_string(),
    }
}

fn command_outcome(t: &ToolResult) -> String {
    if let Some(code) = t.meta.get(META_EXIT_CODE).and_then(Value::as_i64) {
        return format!("exit {code}");
    }
    if let Some(sig) = t.meta.get(META_SIGNAL).and_then(Value::as_str) {
        return format!("signal {sig}");
    }
    match t.status {
        ToolStatus::Ok => "ok",
        ToolStatus::Error => "error",
        ToolStatus::Denied => "denied",
        ToolStatus::Invalid => "invalid",
        ToolStatus::Timeout => "timeout",
        ToolStatus::Interrupted => "interrupted",
    }
    .to_string()
}

/// Compact, bounded breadcrumbs of recent workspace file accesses (last <= 5) and command outcomes
/// (last <= 3) from session records. Returns `None` when nothing has been read, written, or run.
pub fn recent_activity(records: &[Record]) -> Option<String> {
    let mut files: Vec<String> = Vec::new();
    let mut seen_files: HashSet<&str> = HashSet::new();
    let mut commands: Vec<String> = Vec::new();
    for rec in records.iter().rev() {
        let Event::ToolResult(t) = &rec.event else { continue };
        if files.len() < RECENT_FILES_LIMIT
            && t.status == ToolStatus::Ok
            && matches!(t.class, ToolClass::Read | ToolClass::Write)
        {
            if let Some(path) = t.meta.get(META_PATH).and_then(Value::as_str).map(str::trim).filter(|p| !p.is_empty()) {
                if seen_files.insert(path) {
                    let verb = if t.class == ToolClass::Read { "read" } else { "wrote" };
                    files.push(format!("- {verb} {path}"));
                }
            }
        }
        if commands.len() < RECENT_COMMANDS_LIMIT && t.class == ToolClass::Exec {
            let cmd = call_command(records, &t.call_id, &t.name);
            let outcome = command_outcome(t);
            commands.push(format!("- `{cmd}` — {outcome}"));
        }
        if files.len() >= RECENT_FILES_LIMIT && commands.len() >= RECENT_COMMANDS_LIMIT {
            break;
        }
    }
    if files.is_empty() && commands.is_empty() {
        return None;
    }
    files.reverse();
    commands.reverse();
    let mut lines = Vec::with_capacity(1 + files.len() + commands.len());
    lines.push("Recent activity:".to_string());
    for entry in files.into_iter().chain(commands) {
        lines.push(one_line(&entry));
    }
    Some(lines.join("\n"))
}

/// `ms` since the Unix epoch as `YYYY-MM-DD HH:MM UTC`.
pub fn format_utc(ms: u64) -> String {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (hour, minute) = (rem / 3600, (rem % 3600) / 60);
    // Civil date from a day count (proleptic Gregorian), days counted from 1970-01-01.
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferret_core::blob::BlobRef;
    use ferret_core::event::{Author, ToolCall, ToolResult};
    use ferret_core::ledger::{PlanStep, Question, StepStatus};
    use ferret_core::{BlobId, CallId};
    use serde_json::json;

    const EMPTY: &[Record] = &[];

    fn rec(seq: u64, event: Event) -> Record {
        Record { seq, ts_ms: seq, author: Author::Tool, prev: "0".repeat(64), event }
    }

    fn call(seq: u64, id: &str, name: &str, args: Value, class: ToolClass) -> Record {
        rec(
            seq,
            Event::ToolCall(ToolCall { call_id: CallId::from(id), req_id: "r".into(), name: name.into(), args, class }),
        )
    }

    fn result(
        seq: u64,
        id: &str,
        name: &str,
        class: ToolClass,
        out: Option<BlobRef>,
        cut: bool,
        meta: Value,
    ) -> Record {
        rec(
            seq,
            Event::ToolResult(ToolResult {
                exchanges: Vec::new(),
                call_id: CallId::from(id),
                name: name.into(),
                status: ToolStatus::Ok,
                text: String::new(),
                output: out,
                cut,
                class,
                meta: meta.as_object().cloned().unwrap_or_default(),
                duration_ms: 0,
                images: Vec::new(),
            }),
        )
    }

    fn blob(id: &str, lines: u64) -> BlobRef {
        BlobRef { id: BlobId::from(id), bytes: lines * 10, lines }
    }

    fn input<'a>(records: &'a [Record]) -> HudInput<'a> {
        HudInput {
            now_ms: 0,
            records,
            ledger: None,
            ledger_skipped: 0,
            brief: BriefOpts::default(),
            unviewed_min_lines: 1,
            jobs: &[],
            children: &[],
            is_child: false,
            step: 0,
            started_ms: 0,
            budget: Budget::default(),
            finish_gated: true,
            solvable: false,
            stale_controls: &[],
            meter: None,
        }
    }

    #[test]
    fn dates() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        // 2024-02-29 12:34:56 UTC
        assert_eq!(format_utc(1_709_210_096_000), "2024-02-29 12:34 UTC");
        // 2023-12-31 23:59:59.999 UTC
        assert_eq!(format_utc(1_704_067_199_999), "2023-12-31 23:59 UTC");
        // 2026-11-11 21:40 UTC
        assert_eq!(format_utc(1_794_433_200_000), "2026-11-11 21:40 UTC");
        // 2000-03-01 00:00 UTC (after a century leap day)
        assert_eq!(format_utc(951_868_800_000), "2000-03-01 00:00 UTC");
    }

    #[test]
    fn empty_input_is_just_now() {
        assert_eq!(render(&input(EMPTY)), "Now: 1970-01-01 00:00 UTC");
    }

    #[test]
    fn deterministic() {
        let recs = vec![result(1, "a", "bash", ToolClass::Exec, Some(blob("aa", 10)), true, json!({}))];
        assert_eq!(render(&input(&recs)), render(&input(&recs)));
    }

    fn ledger() -> LedgerState {
        LedgerState {
            goal: Some("Fix the parser".into()),
            plan: vec![PlanStep {
                id: "p1".into(),
                text: "Reproduce".into(),
                status: StepStatus::Doing,
                note: String::new(),
                evidence: vec![],
            }],
            questions: vec![
                Question { id: "q1".into(), text: "done one".into(), blocking: true, answer: Some("x".into()) },
                Question {
                    id: "q2".into(),
                    text: "Which branch should this target?".into(),
                    blocking: true,
                    answer: None,
                },
            ],
            ..LedgerState::default()
        }
    }

    #[test]
    fn skipped_ledger_entries_are_said_in_the_state_block() {
        let l = ledger();
        let mut i = input(EMPTY);
        i.ledger = Some(&l);
        assert!(!render(&i).contains("newer ferret"));
        i.ledger_skipped = 3;
        let text = render(&i);
        assert!(text.contains("\n\n3 ledger entries written by a newer ferret are not shown\n\n"), "{text}");
        i.ledger_skipped = 1;
        assert!(render(&i).contains("1 ledger entry written by a newer ferret is not shown"));
        // Without a ledger there is nothing to qualify.
        i.ledger = None;
        assert!(!render(&i).contains("newer ferret"));
    }

    #[test]
    fn mission_and_waiting_sections() {
        let l = ledger();
        let mut i = input(EMPTY);
        i.ledger = Some(&l);
        let expected = format!(
            "Now: 1970-01-01 00:00 UTC\n\nMission state (from the ledger — the ledger tools change it):\n{}\n\nWhere the work stands:\n- Open leads: 1 (p1)\n\nFinish: conclude the goal first — record a run that shows it is met, or that it cannot be met as stated, then finish.\n\nWaiting on the operator (1):\n- q2: Which branch should this target?",
            l.brief(&BriefOpts::default())
        );
        assert_eq!(render(&i), expected);
        assert!(expected.contains("Goal: Fix the parser"));
        // An empty ledger shows nothing.
        let empty = LedgerState::default();
        i.ledger = Some(&empty);
        assert_eq!(render(&i), "Now: 1970-01-01 00:00 UTC");
    }

    #[test]
    fn unviewed_section_with_gap_cap() {
        let recs = vec![
            result(
                1,
                "a",
                "bash",
                ToolClass::Exec,
                Some(blob("7f3a9c1e00000000aa", 18412)),
                true,
                json!({ "shown": [[1, 400], [18013, 18412]] }),
            ),
            result(
                2,
                "b",
                "bash",
                ToolClass::Exec,
                Some(blob("bbbbbbbbbbbbbbbbbb", 100)),
                true,
                json!({ "shown": [[2, 3], [5, 6], [8, 9], [11, 12], [14, 15]] }),
            ),
        ];
        let out = render(&input(&recs));
        assert_eq!(
            out,
            "Now: 1970-01-01 00:00 UTC\n\nOutputs you have not fully looked at (2):\n\
- out:bbbbbbbbbbbbbbbb (bash): 100 lines, 90 never shown — lines 1-1, 4-4, 7-7, 10-10, …\n\
- out:7f3a9c1e00000000 (bash): 18412 lines, 17612 never shown — lines 401-18012"
        );
    }

    #[test]
    fn repeated_section() {
        let mut recs = Vec::new();
        for k in 0..4u64 {
            let id = format!("c{k}");
            recs.push(call(k * 2, &id, "bash", json!({"command": "ls"}), ToolClass::Exec));
            recs.push(result(k * 2 + 1, &id, "bash", ToolClass::Exec, Some(blob("aa", 3)), false, json!({})));
        }
        assert_eq!(
            render(&input(&recs)),
            "Now: 1970-01-01 00:00 UTC\n\nRepeated calls (1) — the result will not change; do something different:\n- bash {\"command\":\"ls\"} — 4 times, same result"
        );
    }

    fn stale_records() -> Vec<Record> {
        vec![
            call(1, "r1", "read", json!({"path": "src/a.rs"}), ToolClass::Read),
            result(2, "r1", "read", ToolClass::Read, None, false, json!({"path": "src/a.rs"})),
            call(3, "t1", "bash", json!({"command": "cargo test -p x\nsecond line"}), ToolClass::Exec),
            result(4, "t1", "bash", ToolClass::Exec, Some(blob("cc", 2)), false, json!({})),
            call(5, "w1", "edit", json!({"path": "src/a.rs"}), ToolClass::Write),
            result(6, "w1", "edit", ToolClass::Write, None, false, json!({"path": "src/a.rs"})),
        ]
    }

    #[test]
    fn stale_section() {
        let recs = stale_records();
        assert_eq!(
            render(&input(&recs)),
            "Now: 1970-01-01 00:00 UTC\n\nOut of date (2):\n\
- src/a.rs changed after you last read it — read it again before relying on what you saw\n\
- src/a.rs changed after you ran `cargo test -p x` — run it again before relying on its result"
        );
    }

    #[test]
    fn stale_exec_without_command_uses_tool_name() {
        let recs = vec![
            call(1, "t1", "run_tests", json!({}), ToolClass::Exec),
            result(2, "t1", "run_tests", ToolClass::Exec, Some(blob("cc", 2)), false, json!({})),
            result(4, "w1", "edit", ToolClass::Write, None, false, json!({"path": "p.rs"})),
        ];
        let out = render(&input(&recs));
        assert!(out.contains("p.rs changed after you ran `run_tests`"), "{out}");
    }

    #[test]
    fn stale_command_is_cut_to_80() {
        let long = "x".repeat(200);
        let recs = vec![
            call(1, "t1", "bash", json!({ "command": long }), ToolClass::Exec),
            result(2, "t1", "bash", ToolClass::Exec, Some(blob("cc", 2)), false, json!({})),
            result(4, "w1", "edit", ToolClass::Write, None, false, json!({"path": "p.rs"})),
        ];
        let out = render(&input(&recs));
        let want = format!("`{}…`", "x".repeat(79));
        assert!(out.contains(&want), "{out}");
    }

    #[test]
    fn running_section_and_ages() {
        let jobs = vec![
            HudJob {
                id: "j3".into(),
                command: "cargo build --release".into(),
                started_ms: 1_000_000 - 4 * 60_000 - 5,
                lines: 220,
            },
            HudJob { id: "j4".into(), command: "sleep 9".into(), started_ms: 1_000_000 - 59_999, lines: 0 },
        ];
        let kids = vec![HudChild {
            id: "s-01jabc".into(),
            role: "worker".into(),
            title: "Find the callers of parse()".into(),
            step: 12,
        }];
        let mut i = input(EMPTY);
        i.now_ms = 1_000_000;
        i.jobs = &jobs;
        i.children = &kids;
        assert_eq!(
            render(&i),
            "Now: 1970-01-01 00:16 UTC\n\nRunning (3):\n\
- job j3 `cargo build --release` — 4 min, 220 lines so far\n\
- job j4 `sleep 9` — <1 min, 0 lines so far\n\
- agent s-01jabc (worker) \"Find the callers of parse()\" — step 12"
        );
    }

    #[test]
    fn budget_shows_only_a_late_heads_up_with_no_number() {
        let mut i = input(EMPTY);
        i.is_child = true;
        i.budget = Budget { max_steps: Some(200), max_minutes: Some(120) };
        // Plenty of room: nothing about the budget at all.
        i.step = 37;
        i.now_ms = 36 * 60_000;
        assert!(!render(&i).contains("budget"), "{}", render(&i));
        // Last 15% of the steps: one heads-up, and no number in it.
        i.step = 170;
        let out = render(&i);
        assert!(
            out.ends_with("do not rush the work that remains.")
                && out.contains("this assignment's budget is nearly used"),
            "{out}"
        );
        assert!(!out.contains("170") && !out.contains(" of "), "{out}");
        // Last 15% of the minutes triggers it too.
        i.step = 0;
        i.now_ms = 102 * 60_000;
        assert!(render(&i).contains("nearly used"), "{}", render(&i));
        // A root says `this session's`.
        i.is_child = false;
        assert!(render(&i).contains("this session's budget is nearly used"), "{}", render(&i));
        // No limit: nothing, however high the step.
        i.budget = Budget::default();
        i.step = 9999;
        assert!(!render(&i).contains("nearly used") && !render(&i).contains("budget"), "{}", render(&i));
    }

    #[test]
    fn a_root_budget_warning_counts_from_where_it_was_granted() {
        // A fresh budget granted by the turn that started at minute 30, two steps ago.
        let mut i = input(EMPTY);
        i.step = 2;
        i.started_ms = 30 * 60_000;
        i.now_ms = 36 * 60_000;
        i.budget = Budget { max_steps: Some(10), max_minutes: Some(20) };
        // Two of ten steps, six of twenty minutes: not near, nothing shown.
        assert!(!render(&i).contains("nearly used"), "{}", render(&i));
        // Nine of ten steps: the last stretch, one heads-up.
        i.step = 9;
        assert!(render(&i).contains("this session's budget is nearly used"), "{}", render(&i));
        // Minutes measured from `started_ms`: eighteen of twenty, from minute 30.
        i.step = 2;
        i.now_ms = 48 * 60_000;
        assert!(render(&i).contains("nearly used"), "{}", render(&i));
        // No limit, no line.
        i.budget = Budget::default();
        assert_eq!(render(&i), "Now: 1970-01-01 00:48 UTC");
    }

    #[test]
    fn the_finish_line_says_why_finish_is_closed() {
        use ferret_core::ledger::{FinishRecord, GoalMet, GoalMetStatus, Obligation, Release};
        let mut l = LedgerState { goal: Some("fix it".into()), ..LedgerState::default() };
        l.goal_met = Some(GoalMet { status: GoalMetStatus::Open, note: String::new(), evidence: vec![], n: 0 });
        let mut i = input(EMPTY);
        i.ledger = Some(&l);
        assert!(render(&i).contains("\n\nFinish: conclude the goal first"), "{}", render(&i));
        // A child is not told about finish.
        i.is_child = true;
        assert!(!render(&i).contains("Finish:"));
        i.is_child = false;

        // An open objection of a verifier: a steady line, no count.
        let rejected = |id: &str, accepted: bool| FinishRecord {
            id: id.into(),
            summary: "s".into(),
            evidence: vec![],
            accepted: Some(accepted),
            objections: vec!["o".into()],
            reopened_goal: false,
        };
        let mut done = l.clone();
        done.goal_met =
            Some(GoalMet { status: GoalMetStatus::Supported, note: "ran".into(), evidence: vec!["e1".into()], n: 4 });
        done.finishes = vec![rejected("f1", false), rejected("f2", true), rejected("f3", false), rejected("f4", false)];
        done.obligations.push(Obligation {
            id: "o1".into(),
            kind: ObligationKind::Objection,
            text: "no run".into(),
            reference: "f4".into(),
            outcome: None,
        });
        i.ledger = Some(&done);
        assert!(render(&i).contains("\n\nFinish: the check raised an objection"), "{}", render(&i));
        // The check reopened the goal (a fresh start): one line for both, which names no attempt.
        let mut reopened = done.clone();
        reopened.goal_met = Some(GoalMet { status: GoalMetStatus::Open, note: String::new(), evidence: vec![], n: 7 });
        i.ledger = Some(&reopened);
        let out = render(&i);
        assert!(out.contains("\n\nFinish: the goal is open. Answer each open objection"), "{out}");
        assert_eq!(out.matches("Finish:").count(), 1, "{out}");
        i.ledger = Some(&done);
        // Settled objection and a concluded goal: no line. Neither with a release.
        let mut settled = done.clone();
        settled.obligations[0].outcome = Some("settled".into());
        i.ledger = Some(&settled);
        assert!(!render(&i).contains("Finish:"), "{}", render(&i));
        let mut released = l.clone();
        released.release = Some(Release { reason: "stop".into(), n: 2 });
        i.ledger = Some(&released);
        assert!(!render(&i).contains("Finish:"), "{}", render(&i));
        // A release also hides an open objection: finish will be allowed.
        let mut released_objected = done.clone();
        released_objected.release = Some(Release { reason: "stop".into(), n: 9 });
        i.ledger = Some(&released_objected);
        assert!(!render(&i).contains("Finish:"), "{}", render(&i));
    }

    #[test]
    fn all_sections_together() {
        let l = ledger();
        let mut recs = stale_records();
        recs.push(result(
            0,
            "u",
            "bash",
            ToolClass::Exec,
            Some(blob("dd00000000000000", 50)),
            true,
            json!({ "shown": [[1, 10]] }),
        ));
        let jobs = vec![HudJob { id: "j1".into(), command: "make".into(), started_ms: 0, lines: 1 }];
        let mut i = input(&recs);
        i.ledger = Some(&l);
        i.jobs = &jobs;
        i.is_child = true;
        i.step = 2;
        i.budget = Budget { max_steps: Some(10), max_minutes: None };
        let expected = format!(
            "Now: 1970-01-01 00:00 UTC\n\n\
Mission state (from the ledger — the ledger tools change it):\n{}\n\n\
Where the work stands:\n- Open leads: 1 (p1)\n\
- Attempts run in this session: 2; ruled out with evidence: 0. A failed attempt rules out that attempt, not the approach.\n\n\
Outputs you have not fully looked at (1):\n\
- out:dd00000000000000 (bash): 50 lines, 40 never shown — lines 11-50\n\n\
Out of date (2):\n\
- src/a.rs changed after you last read it — read it again before relying on what you saw\n\
- src/a.rs changed after you ran `cargo test -p x` — run it again before relying on its result\n\n\
Running (1):\n- job j1 `make` — <1 min, 1 lines so far\n\n\
Waiting on the operator (1):\n- q2: Which branch should this target?",
            l.brief(&BriefOpts::default())
        );
        assert_eq!(render(&i), expected);
    }

    #[test]
    fn frontier_block_sits_after_the_mission_state_for_leads_and_children() {
        use ferret_core::ledger::{Claim, ClaimStatus};
        let mut l = ledger();
        l.claims = vec![Claim {
            assets: Vec::new(),
            branches_from: Vec::new(),
            challenges: Vec::new(),
            id: "c1".into(),
            text: "the parser drops the last token".into(),
            status: ClaimStatus::Supported,
            note: String::new(),
            evidence: vec!["e1".into()],
        }];
        let recs = vec![result(1, "a", "bash", ToolClass::Exec, None, false, json!({}))];
        for is_child in [false, true] {
            let mut i = input(&recs);
            i.ledger = Some(&l);
            i.is_child = is_child;
            let text = render(&i);
            let want = "\n\nWhere the work stands:\n- Established: 1 (c1); latest c1: the parser drops the last token\n- Open leads: 1 (p1)\n- Attempts run in this session: 1; ruled out with evidence: 0. A failed attempt rules out that attempt, not the approach.";
            assert!(text.contains(want), "{text}");
            let mission = text.find("Mission state").unwrap_or(usize::MAX);
            let block = text.find("Where the work stands").unwrap_or(0);
            let waiting = text.find("Waiting on the operator").unwrap_or(0);
            assert!(mission < block && block < waiting, "{text}");
        }
    }

    #[test]
    fn frontier_block_is_absent_without_anything_to_show() {
        let empty = LedgerState::default();
        let mut i = input(EMPTY);
        i.ledger = Some(&empty);
        assert_eq!(render(&i), "Now: 1970-01-01 00:00 UTC");
        // No ledger: no block, even with attempts in the records.
        let recs = vec![result(1, "a", "bash", ToolClass::Exec, None, false, json!({}))];
        assert!(!render(&input(&recs)).contains("Where the work stands"));
        // A ledger whose only content is a done plan step has nothing open to show.
        let mut done = ledger();
        done.plan[0].status = StepStatus::Done;
        i.ledger = Some(&done);
        assert!(!render(&i).contains("Where the work stands"));
    }

    #[test]
    fn frontier_lists_are_capped_and_security_text_stays_out() {
        use ferret_core::security_state::{Asset, AssetKind, CoverageDisposition};
        let mut l = LedgerState::default();
        for k in 0..10 {
            let id = format!("as-{k:02}");
            l.security.assets.insert(
                id.clone(),
                Asset {
                    id,
                    kind: AssetKind::Host,
                    locator: "SECRET locator".into(),
                    evidence: vec![],
                    mandatory: true,
                    parent: None,
                    coverage: CoverageDisposition::Untested,
                    n: k,
                },
            );
        }
        let mut i = input(EMPTY);
        i.ledger = Some(&l);
        let text = render(&i);
        assert!(
            text.contains(
                "Where the work stands:\n- Surfaces: 0 of 10 closed; untested: as-00, as-01, as-02, as-03, as-04, as-05, as-06, as-07, …"
            ),
            "{text}"
        );
        assert!(!text.contains("SECRET"), "{text}");
    }

    #[test]
    fn caps_and_more_marker() {
        let kids: Vec<HudChild> =
            (0..11).map(|k| HudChild { id: format!("s{k}"), role: "w".into(), title: "t".into(), step: k }).collect();
        let mut i = input(EMPTY);
        i.children = &kids;
        let out = render(&i);
        assert!(out.contains("Running (11):"));
        assert!(out.contains("- agent s7 (w)"));
        assert!(!out.contains("- agent s8 (w)"));
        assert!(out.ends_with("\n- (+3 more)"));
    }

    #[test]
    fn lines_are_flat_and_cut_on_characters() {
        let title = format!("é\nñ{}", "漢".repeat(400));
        let kids = vec![HudChild { id: "s1".into(), role: "w".into(), title, step: 1 }];
        let mut i = input(EMPTY);
        i.children = &kids;
        let out = render(&i);
        let entry = out.lines().last().unwrap_or("");
        assert_eq!(entry.chars().count(), MAX_LINE);
        assert!(entry.ends_with('…'));
        assert!(entry.contains("é ñ"));
        assert_eq!(out.lines().count(), 4);
    }

    #[test]
    fn re_read_drops_stale_read() {
        let mut recs = stale_records();
        // A newer read of the same path after the edit.
        recs.push(result(8, "r2", "read", ToolClass::Read, None, false, json!({"path": "src/a.rs"})));
        let out = render(&input(&recs));
        assert!(!out.contains("changed after you last read it"), "{out}");
    }

    #[test]
    fn stale_dedup_keeps_one_entry_per_key() {
        let items = stale_lines(&stale_records());
        assert_eq!(items.len(), 2);
    }
    #[test]
    fn typed_security_hud_is_bounded_and_does_not_disclose_values() {
        use ferret_core::security_state::{Asset, AssetKind, AttemptInput, CoverageDisposition};
        let mut ledger = LedgerState::default();
        for n in 0..12 {
            let id = format!("as-{n:02}");
            ledger.security.assets.insert(
                id.clone(),
                Asset {
                    id,
                    kind: AssetKind::Endpoint,
                    locator: "https://private/?token=SECRET".into(),
                    evidence: vec![],
                    mandatory: true,
                    parent: None,
                    coverage: CoverageDisposition::Untested,
                    n,
                },
            );
        }
        ledger.security.vector_attempts.insert(
            "SECRET vector".into(),
            vec![AttemptInput { vector: "SECRET vector".into(), summary: "SECRET attempt".into(), evidence: vec![] }],
        );
        let mut args = input(&[]);
        args.ledger = Some(&ledger);
        let text = render(&args);
        assert!(text.contains("Mandatory security coverage (12)"));
        assert!(text.contains("(+4 more)"));
        assert!(text.contains("1 vector groups, 1 retained attempts"));
        assert!(!text.contains("SECRET"));
        assert_eq!(text, render(&args));
    }

    #[test]
    fn route_notices_respect_credential_expiry_and_explicit_acknowledgment() {
        use ferret_core::security_state::{BlockedRoute, Condition, ConditionKind, Credential, CredentialInput};
        let mut ledger = LedgerState::default();
        let condition = Condition { kind: ConditionKind::Auth, value: "SECRET scope".into() };
        ledger
            .security
            .blocked
            .insert("c1".into(), BlockedRoute { target: "c1".into(), conditions: vec![condition.clone()], n: 1 });
        ledger.security.credentials.insert(
            "cr-1".into(),
            Credential {
                id: "cr-1".into(),
                input: CredentialInput {
                    asset: "as-1".into(),
                    principal: "SECRET user".into(),
                    secret_handle: "out:SECRET".into(),
                    evidence: vec![],
                    unlocks: vec![condition],
                    expires_ms: Some(200),
                },
                n: 2,
            },
        );
        let render_at = |state: &LedgerState, now| {
            let mut args = input(&[]);
            args.ledger = Some(state);
            args.now_ms = now;
            render(&args)
        };
        let first = render_at(&ledger, 100);
        assert!(first.contains("Routes to revisit"));
        assert!(!first.contains("SECRET"));
        assert!(render_at(&ledger, 100).contains("Routes to revisit"), "rendering must not acknowledge state");
        assert!(!render_at(&ledger, 200).contains("Routes to revisit"));
        ledger.security.revisited.insert("c1".into(), 3);
        assert!(!render_at(&ledger, 100).contains("Routes to revisit"));
    }

    #[test]
    fn hud_surfaces_open_coverage_follow_ups_and_active_findings() {
        use ferret_core::security_state::{
            surface_coverage_id, Finding, FindingConfidence, FindingSeverity, FindingStatus, SurfaceCoverage,
            SurfaceOutcome,
        };
        use ferret_core::SessionId;

        let mut ledger = LedgerState::default();
        let cid = surface_coverage_id("POST /api/refund", "IDOR");
        ledger.security.surface_coverage.insert(
            cid.clone(),
            SurfaceCoverage {
                id: cid,
                surface: "POST /api/refund".into(),
                risk_area: "IDOR".into(),
                asset: None,
                outcome: SurfaceOutcome::NeedsFollowUp,
                control: None,
                location: None,
                control_sha256: None,
                control_commit: None,
                reason: Some("Need second tenant token".into()),
                evidence: vec![],
                recorded_by: SessionId::from("s-lead"),
                updated_by: SessionId::from("s-lead"),
                created_n: 1,
                updated_n: 1,
                history: vec![],
            },
        );
        ledger.security.findings.insert(
            "fn-abcdef0123456789".into(),
            Finding {
                id: "fn-abcdef0123456789".into(),
                title: "SQLi in /search".into(),
                description: "desc".into(),
                impact: "impact".into(),
                target: "https://app.test".into(),
                severity: FindingSeverity::High,
                cvss: Some(ferret_core::security_state::CvssScore(82)),
                cvss_vector: None,
                cvss_breakdown: None,
                evidence: vec!["e1".into()],
                counterevidence: "none".into(),
                confidence: FindingConfidence::High,
                confidence_rationale: None,
                severity_change_conditions: "auth".into(),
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
                code_locations: vec![],
                fix_verification: None,
                http_exchanges: vec![],
                asset: None,
                claim: None,
                fingerprint: Some("fp-test".into()),
                status: FindingStatus::Active,
                withdrawn_reason: None,
                verification_status: ferret_core::security_state::VerificationStatus::Unverified,
                verified_by: None,
                verification_notes: vec![],
                verified_at_ms: None,
                recorded_by: SessionId::from("s-lead"),
                updated_by: SessionId::from("s-lead"),
                created_n: 2,
                updated_n: 2,
                revisions: vec![],
            },
        );
        let mut args = input(&[]);
        args.ledger = Some(&ledger);
        let out = render(&args);
        assert!(out.contains("Open surface coverage follow-ups (1):"), "{out}");
        assert!(out.contains("POST /api/refund / IDOR"), "{out}");
        assert!(out.contains("Recorded security findings (1):"), "{out}");
        assert!(out.contains("SQLi in /search") && out.contains("CVSS 8.2"), "{out}");
    }

    #[test]
    fn brief_opts_are_capped_only_for_a_reader_of_the_ledger() {
        let with = vec!["bash".to_string(), "ledger".to_string()];
        let without = vec!["bash".to_string(), "security_record".to_string()];
        assert_eq!(brief_opts(&with), BriefOpts::default());
        assert_eq!(brief_opts(&without), BriefOpts::uncapped());
        assert_eq!(brief_opts(&[]), BriefOpts::uncapped());
    }

    #[test]
    fn recent_activity_is_bounded_deduplicated_and_omitted_when_empty() {
        assert_eq!(recent_activity(EMPTY), None);

        let mut recs = Vec::new();
        let mut seq = 1u64;
        // 7 file accesses with a re-write of f0.rs at the end; only the last 5 distinct paths stay.
        for i in 0..7 {
            let path = format!("src/f{i}.rs");
            let id = format!("rf{i}");
            recs.push(call(seq, &id, "read", json!({"path": path}), ToolClass::Read));
            seq += 1;
            recs.push(result(seq, &id, "read", ToolClass::Read, None, false, json!({"path": path})));
            seq += 1;
        }
        // Failed read is ignored; re-write of f0 updates its verb and promotes it to latest.
        recs.push(rec(
            seq,
            Event::ToolResult(ToolResult {
                exchanges: Vec::new(),
                call_id: CallId::from("rf_err"),
                name: "read".into(),
                status: ToolStatus::Error,
                text: "missing".into(),
                output: None,
                cut: false,
                class: ToolClass::Read,
                meta: json!({"path": "src/missing.rs"}).as_object().cloned().unwrap(),
                duration_ms: 0,
                images: Vec::new(),
            }),
        ));
        seq += 1;
        recs.push(call(seq, "wf0", "edit", json!({"path": "src/f0.rs"}), ToolClass::Write));
        seq += 1;
        recs.push(result(seq, "wf0", "edit", ToolClass::Write, None, false, json!({"path": "src/f0.rs"})));
        seq += 1;

        // 4 exec commands; only the last 3 stay.
        for (i, meta) in [json!({"exit_code": 0}), json!({"exit_code": 2}), json!({"signal": "TERM"}), json!({})]
            .into_iter()
            .enumerate()
        {
            let id = format!("cmd{i}");
            let cmd = format!("step_{i} --flag\nignored_second_line");
            recs.push(call(seq, &id, "bash", json!({"command": cmd}), ToolClass::Exec));
            seq += 1;
            recs.push(result(seq, &id, "bash", ToolClass::Exec, None, false, meta));
            seq += 1;
        }

        let block = recent_activity(&recs).expect("activity expected");
        assert_eq!(
            block,
            "Recent activity:\n\
- read src/f3.rs\n\
- read src/f4.rs\n\
- read src/f5.rs\n\
- read src/f6.rs\n\
- wrote src/f0.rs\n\
- `step_1 --flag` — exit 2\n\
- `step_2 --flag` — signal TERM\n\
- `step_3 --flag` — ok"
        );
    }

    #[test]
    fn consecutive_non_ok_same_tool_streak_warns_at_four_and_clears_on_ok_or_tool_change() {
        let non_ok = |seq: u64, name: &str, status: ToolStatus| {
            rec(
                seq,
                Event::ToolResult(ToolResult {
                    exchanges: Vec::new(),
                    call_id: CallId::from(format!("c{seq}")),
                    name: name.into(),
                    status,
                    text: format!("err {seq}"),
                    output: None,
                    cut: false,
                    class: ToolClass::State,
                    meta: Default::default(),
                    duration_ms: 0,
                    images: Vec::new(),
                }),
            )
        };
        let mut recs = vec![
            non_ok(1, "security_record", ToolStatus::Invalid),
            non_ok(2, "security_record", ToolStatus::Error),
            non_ok(3, "security_record", ToolStatus::Denied),
        ];
        // 3 in a row: below threshold.
        assert!(!render(&input(&recs)).contains("Failing tool streak"));

        // 4th non-Ok on the same tool triggers the HUD section.
        recs.push(non_ok(4, "security_record", ToolStatus::Timeout));
        let out = render(&input(&recs));
        assert!(
            out.contains(
                "Failing tool streak (1) — read the refusal and change arguments or tool:\n\
- security_record — 4 consecutive non-ok calls (latest: timeout)"
            ),
            "{out}"
        );

        // Switching to a different tool resets the streak.
        let mut switched = recs.clone();
        switched.push(non_ok(5, "security_query", ToolStatus::Error));
        assert!(!render(&input(&switched)).contains("Failing tool streak"));

        // Succeeding on the same tool clears the streak immediately.
        recs.push(result(5, "c5", "security_record", ToolClass::State, None, false, json!({})));
        assert!(!render(&input(&recs)).contains("Failing tool streak"));
    }

    #[test]
    fn hud_surfaces_refuted_findings_and_stale_ruled_out_controls() {
        use ferret_core::security_state::{
            Finding, FindingConfidence, FindingSeverity, FindingStatus, StaleControl, StalenessReason,
            VerificationStatus,
        };
        use ferret_core::SessionId;

        let mut ledger = LedgerState::default();
        ledger.security.findings.insert(
            "fn-refuted0001".into(),
            Finding {
                id: "fn-refuted0001".into(),
                title: "Auth bypass candidate".into(),
                description: "desc".into(),
                impact: "impact".into(),
                target: "https://app.test".into(),
                severity: FindingSeverity::High,
                cvss: None,
                cvss_vector: None,
                cvss_breakdown: None,
                evidence: vec!["e1".into()],
                counterevidence: "none".into(),
                confidence: FindingConfidence::High,
                confidence_rationale: None,
                severity_change_conditions: "auth".into(),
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
                code_locations: vec![],
                fix_verification: None,
                http_exchanges: vec![],
                asset: None,
                claim: None,
                fingerprint: None,
                status: FindingStatus::Active,
                withdrawn_reason: None,
                verification_status: VerificationStatus::Refuted,
                verified_by: Some("s-judge".into()),
                verification_notes: vec!["Missing repro".into()],
                verified_at_ms: Some(1234),
                recorded_by: SessionId::from("s-lead"),
                updated_by: SessionId::from("s-lead"),
                created_n: 1,
                updated_n: 2,
                revisions: vec![],
            },
        );
        let stale = [StaleControl {
            coverage_id: "cv-stale0001".into(),
            surface: "POST /api/admin".into(),
            risk_area: "authz".into(),
            control: "check_auth".into(),
            location: "src/auth.rs:10".into(),
            file_path: "src/auth.rs".into(),
            recorded_sha256: "a".repeat(64),
            current_sha256: Some("b".repeat(64)),
            control_commit: None,
            reason: StalenessReason::HashMismatch,
        }];
        let mut args = input(&[]);
        args.ledger = Some(&ledger);
        args.stale_controls = &stale;
        let out = render(&args);
        assert!(out.contains("Stale ruled-out controls (1):"), "{out}");
        assert!(out.contains("cv-stale0001 (src/auth.rs): backing file hash_mismatch"), "{out}");
        assert!(out.contains("Recorded security findings (1):"), "{out}");
        assert!(out.contains("confidence: high, refuted"), "{out}");
        assert!(out.contains("Refuted security findings (1):"), "{out}");
    }

    fn session_start_record(workspace: &str, pack: &str, role: &str, termination: Termination) -> Record {
        use ferret_core::event::{ModelRef, ReasoningReplay, SessionStart, SCHEMA};
        use ferret_core::{MissionId, SessionId};
        rec(
            0,
            Event::SessionStart(SessionStart {
                session: SessionId::from("s-cov"),
                mission: MissionId::from("m-cov"),
                parent: None,
                workspace: workspace.into(),
                pack: pack.into(),
                role: role.into(),
                termination,
                model: ModelRef { profile: "local".into(), model: "m".into(), context_window: 128_000 },
                reasoning_replay: ReasoningReplay::All,
                system_prompt: "sys".into(),
                tools: Vec::new(),
                budget: Budget::default(),
                unattended: false,
                title: "audit".into(),
                project_instructions: Vec::new(),
                mcp: Vec::new(),
                intercept: false,
                target: None,
                creds: None,
                creds_profiles: Vec::new(),
                schema: SCHEMA,
            }),
        )
    }

    #[test]
    fn source_coverage_line_renders_for_security_pack_and_active_security_state() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        for f in ["a.rs", "b.rs", "c.rs", "d.rs"] {
            std::fs::write(dir.path().join("src").join(f), "fn f() {}\n").unwrap();
        }
        let ws = dir.path().to_str().unwrap();
        let a_path = dir.path().join("src/a.rs");
        let recs = vec![
            session_start_record(ws, "vr", "researcher", Termination::Explicit),
            call(1, "r1", "read", json!({"path": "src/a.rs"}), ToolClass::Read),
            result(2, "r1", "read", ToolClass::Read, None, false, json!({"path": a_path.to_str().unwrap()})),
            call(3, "g1", "grep", json!({"pattern": "fn f"}), ToolClass::Nav),
            rec(
                4,
                Event::ToolResult(ToolResult {
                    exchanges: Vec::new(),
                    call_id: CallId::from("g1"),
                    name: "grep".into(),
                    status: ToolStatus::Ok,
                    text: "src/b.rs:1:fn f() {}\n".into(),
                    output: None,
                    cut: false,
                    class: ToolClass::Nav,
                    meta: Default::default(),
                    duration_ms: 1,
                    images: Vec::new(),
                }),
            ),
        ];

        let out = render(&input(&recs));
        assert!(out.contains("Source files read: 1/4 (25.0%)"), "{out}");
        assert!(!out.contains("context") && !out.contains("token"), "must never leak context gauges: {out}");

        // Non-security pack still shows the line when security state is active in the ledger.
        let mut core_recs = recs.clone();
        core_recs[0] = session_start_record(ws, "core", "lead", Termination::Explicit);
        assert!(!render(&input(&core_recs)).contains("Source files read:"));

        let mut ledger = LedgerState::default();
        ledger.security.assets.insert(
            "as-1".into(),
            ferret_core::security_state::Asset {
                id: "as-1".into(),
                kind: ferret_core::security_state::AssetKind::Host,
                locator: "local".into(),
                evidence: vec![],
                mandatory: false,
                parent: None,
                coverage: ferret_core::security_state::CoverageDisposition::Untested,
                n: 1,
            },
        );
        let mut with_sec = input(&core_recs);
        with_sec.ledger = Some(&ledger);
        assert!(render(&with_sec).contains("Source files read: 1/4 (25.0%)"));
    }

    #[test]
    fn source_coverage_line_omitted_for_chat_and_empty_workspaces() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main.rs"), "fn main() {}\n").unwrap();
        let ws = dir.path().to_str().unwrap();

        let chat_recs = vec![session_start_record(ws, "vr", "chat", Termination::Free)];
        assert!(!render(&input(&chat_recs)).contains("Source files read:"));

        let free_recs = vec![session_start_record(ws, "vr", "researcher", Termination::Free)];
        assert!(!render(&input(&free_recs)).contains("Source files read:"));

        let empty_dir = tempfile::tempdir().unwrap();
        let empty_recs = vec![session_start_record(
            empty_dir.path().to_str().unwrap(),
            "vr",
            "researcher",
            Termination::Explicit,
        )];
        assert!(!render(&input(&empty_recs)).contains("Source files read:"));
    }

    #[test]
    fn meter_is_off_by_default_and_advice_free_when_enabled() {
        assert!(!render(&input(EMPTY)).contains("Meter:"));

        let mut i = input(EMPTY);
        i.meter = Some(HudMeter {
            step: 14,
            context_tokens: 84_000,
            context_limit: Some(400_000),
            total_prompt_tokens: 500_000,
            total_cached_tokens: 460_000,
            total_completion_tokens: 18_500,
            elapsed_ms: 12 * 60_000,
            cost_usd: Some(1.425),
        });
        let out = render(&i);
        assert!(
            out.contains("Meter: step 14 · ctx 84k / 400k (21%) · total in 500k (92% cached) out 18k · 12m · $1.43"),
            "{out}"
        );
        // No advice / pressure wording.
        assert!(!out.to_lowercase().contains("wrap up") && !out.to_lowercase().contains("hurry"), "{out}");

        // Without pricing configured, cost is omitted.
        let mut no_cost = input(EMPTY);
        no_cost.meter = Some(HudMeter {
            step: 3,
            context_tokens: 950,
            context_limit: None,
            total_prompt_tokens: 0,
            total_cached_tokens: 0,
            total_completion_tokens: 200,
            elapsed_ms: 45_000,
            cost_usd: None,
        });
        let out2 = render(&no_cost);
        assert!(out2.contains("Meter: step 3 · ctx 950 · total in 0 out 200 · 45s"), "{out2}");
        assert!(!out2.contains('$'), "{out2}");
    }
}
