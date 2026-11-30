//! A session's scorecard: what its work took, and how often the harness sent it back. Pure over the
//! log records of one session.
//!
//! CONTRACT.
//!
//! A change to the harness (a prompt, a gate, a tool's shape) is meant to make the model's work cheaper
//! or its results better. Whether it did is a question about runs, and these are the numbers that answer
//! it: the same ones for a scripted run against the mock server (`ferret-agent`'s `evalkit`) and for a
//! recorded run of a real model (`ferret score`). They are counts of records, not judgements: nothing here
//! reads prose, and nothing here knows whether a result was right. Whether the task was solved is the
//! business of an oracle outside the session (`docs/SECURITY-EVAL.md`).
//!
//! `score(records)` reads the session's *own* records: those from its last `session_start` or `forked`
//! record on (a fork's log begins with a copy of its parent's log, which is the parent's work). With
//! neither record, all of them.
//!
//! - `steps`: `model_request` records with purpose `Step` (a digest request is not a step).
//! - `finished`: a `finish` result with status `Ok` exists. `steps_to_finish`: the steps requested up to
//!   the first such result; `None` without one. A run that did not finish is censored, not fast: `None`
//!   is never to be read as zero, and a mean over runs is a mean over the finished ones only, reported
//!   with how many those are.
//! - `calls`: the tool calls of the session's `model_response` records, complete or not.
//!   `malformed_calls`: those not `complete` (the output limit cut them: they never ran) and the
//!   `tool_result`s with status `Invalid` (arguments that do not fit the tool, a tool that does not
//!   exist: nothing ran). `malformed_call_rate()` is malformed / calls, `None` with no calls.
//! - `finish_calls`: `tool_result`s of `finish`. `finish_refusals`: those whose status is not `Ok`,
//!   whatever held the result back (a quote, the goal not concluded, open ledger items, running work, the
//!   verifier, a fault). `Invalid` ones count here and as malformed.
//! - `quote_refusals`: results with `meta[META_REFUSAL] == REFUSAL_QUOTE`: a `finish` or an `evidence`
//!   whose quote did not check. Each is a step spent on repairing a quote.
//! - `verifier_accepts`: `finish` results with status `Ok` and `meta[META_VERIFIED] == true`.
//!   `verifier_rejections`: `finish` results with `meta[META_REFUSAL] == REFUSAL_VERIFIER`.
//!   `verifier_accept_rate()` is accepts / (accepts + rejections), `None` when no verifier judged a
//!   finish.
//! - `fresh_starts`: `compaction` records with reason `fresh_start` (a fresh start after a finish that was
//!   not accepted), and old `reweave` records whose evictions include a `Remove` (what it was before).
//! - `hand_offs`, `asks`: `tool_result`s with status `Ok` of `hand_off` (a child returned its assignment
//!   unfinished) and of `ask_for` (a lead asked the operator for budget, a tool, a hint or direction).
//!   Neither is a finish, and neither says the work was wrong; they show how often a session used a way
//!   out that is not one. Stuck-inbox openings are not counted: the log records them as a question
//!   like any other (`ask_user` opens the same kind), so telling them apart would mean reading prose.
//! - `unrecorded`: true when a `finish` result with status `Ok` has no `META_VERIFIED`: the log was
//!   written before the harness recorded these facts, so its verifier and quote counts are not zero but
//!   unknown, and the rates are `None`.
//! - Operational telemetry (`#[serde(default)]`, omitted from `COLUMNS` so `cells()` keeps its 10-column
//!   table layout): `output_cuts` (`ModelResponse` with `FinishReason::Length`, deduplicated with its
//!   follow-up `NoteKind::OutputCut`), `model_retries` (`attempts.saturating_sub(1)` across
//!   `ModelResponse` records), `prompt_tokens_total`, `cached_tokens_total`, and `completion_tokens_total`
//!   (`usage.prompt_tokens`, `usage.cached_tokens`, and `usage.completion_tokens` across `ModelResponse`
//!   records, with `cache_hit_rate()` and `uncached_prompt_tokens()`), `verified_findings` (populated from
//!   mission security state and summed in `add()`, with `verified_findings_per_1m_uncached()` and
//!   `efficiency_summary()`), and `child_incomplete` (`ChildSettled` records with `BudgetExhausted`,
//!   `Stopped`, or `Failed` outcome).
//!
//! `add(other)` adds another session's work to a total: every count is summed, `unrecorded` is true if
//! either is, and `finished`/`steps_to_finish` stay as they are (the result of a mission is its lead's,
//! so the lead's card is the one others are added to).
//!
//! `cells()` is the card as a table row under the headings `COLUMNS`, for the two places that print one
//! (`evalkit::table`, `ferret score`), so that both say the same thing the same way: `steps`; `to finish`
//! (`-` for a run that did not finish); `calls`; `malformed` as `{n} ({pct}%)`, the rate rounded to a
//! whole per cent, `-` with no calls; `finish refused` as `{refusals} of {finish calls}`; `quote refused`;
//! `verifier` as `{accepts} of {finishes judged}`, `-` when none was judged; `fresh starts`; `hand offs`;
//! `asks`. `quote
//! refused` and `verifier` are `?` on an `unrecorded` card.
//!
//! Tests required: an empty log; each count from records that carry it and not from those that do not; a
//! fork's copied prefix left out; a run that never finished; the rates with and without a denominator; a
//! log without the meta keys; `add`; `cells` for a full card, an empty one and an unrecorded one.

use crate::event::{
    ChildOutcome, Event, EvictAction, FinishReason, NoteKind, Purpose, Record, ToolStatus, META_REFUSAL,
    META_REPAIRED, META_VERIFIED, REFUSAL_CEREMONY, REFUSAL_QUOTE, REFUSAL_VERIFIER,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The counts of one session (or, after [`Scorecard::add`], of several). See the module contract.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scorecard {
    pub steps: u64,
    pub finished: bool,
    pub steps_to_finish: Option<u64>,
    pub calls: u64,
    pub malformed_calls: u64,
    pub finish_calls: u64,
    pub finish_refusals: u64,
    pub quote_refusals: u64,
    pub verifier_accepts: u64,
    pub verifier_rejections: u64,
    pub fresh_starts: u64,
    /// `hand_off` calls that were accepted: an assignment returned unfinished (a child's way out).
    #[serde(default)]
    pub hand_offs: u64,
    /// `ask_for` calls that were accepted: the operator asked for budget, a tool, a hint or direction.
    #[serde(default)]
    pub asks: u64,
    /// Stop-gate nudges caused by a reply with no tool calls or an empty reply.
    #[serde(default)]
    pub text_only_nudges: u64,
    /// Tool calls whose arguments were repaired or normalized by the harness (`META_REPAIRED`).
    #[serde(default)]
    pub repaired_calls: u64,
    /// Tool calls refused by a harness ceremony or shape check (`REFUSAL_CEREMONY`).
    #[serde(default)]
    pub ceremony_refusals: u64,
    /// Model responses cut short by the output token limit (`FinishReason::Length`).
    #[serde(default)]
    pub output_cuts: u64,
    /// Transient model request retries (`attempts.saturating_sub(1)` across `ModelResponse` records).
    #[serde(default)]
    pub model_retries: u64,
    /// Cumulative `usage.prompt_tokens` across the session's `ModelResponse` records.
    #[serde(default)]
    pub prompt_tokens_total: u64,
    /// Cumulative `usage.cached_tokens` across the session's `ModelResponse` records.
    #[serde(default)]
    pub cached_tokens_total: u64,
    /// Cumulative `usage.completion_tokens` across the session's `ModelResponse` records.
    #[serde(default)]
    pub completion_tokens_total: u64,
    /// Verified security findings attributed to this mission/run (populated from mission security state).
    #[serde(default)]
    pub verified_findings: u64,
    /// Spawned child sessions that settled incomplete (`BudgetExhausted`, `Stopped`, or `Failed`).
    #[serde(default)]
    pub child_incomplete: u64,
    pub unrecorded: bool,
}

impl Scorecard {
    /// Malformed calls per call made; `None` when the session made no call.
    pub fn malformed_call_rate(&self) -> Option<f64> {
        ratio(self.malformed_calls, self.calls)
    }

    /// Cached prompt tokens per prompt token sent; `None` when `prompt_tokens_total` is zero.
    pub fn cache_hit_rate(&self) -> Option<f64> {
        ratio(self.cached_tokens_total, self.prompt_tokens_total)
    }

    /// Non-cached prompt tokens processed (`prompt_tokens_total.saturating_sub(cached_tokens_total)`).
    pub fn uncached_prompt_tokens(&self) -> u64 {
        self.prompt_tokens_total.saturating_sub(self.cached_tokens_total)
    }

    /// Verified findings per 1,000,000 uncached prompt tokens; `None` when `uncached_prompt_tokens()` is zero.
    pub fn verified_findings_per_1m_uncached(&self) -> Option<f64> {
        let uncached = self.uncached_prompt_tokens();
        (uncached > 0).then(|| (self.verified_findings as f64) * 1_000_000.0 / (uncached as f64))
    }

    /// Human-readable summary of compute efficiency: uncached prompt tokens, completion tokens,
    /// and verified findings per 1M uncached prompt tokens.
    pub fn efficiency_summary(&self) -> String {
        let uncached = self.uncached_prompt_tokens();
        match self.verified_findings_per_1m_uncached() {
            Some(rate) => format!(
                "{uncached} uncached prompt, {} completion, {} verified ({rate:.2}/1M uncached)",
                self.completion_tokens_total, self.verified_findings
            ),
            None => format!(
                "{uncached} uncached prompt, {} completion, {} verified (-/1M uncached)",
                self.completion_tokens_total, self.verified_findings
            ),
        }
    }

    /// Finishes a verifier accepted per finish a verifier judged; `None` when none was judged, or when
    /// the log does not record verdicts.
    pub fn verifier_accept_rate(&self) -> Option<f64> {
        if self.unrecorded {
            return None;
        }
        ratio(self.verifier_accepts, self.verifier_accepts.saturating_add(self.verifier_rejections))
    }

    /// Calls and turns lost to harness tax: malformed calls, quote refusals, ceremony refusals, and
    /// text-only nudges.
    pub fn harness_tax_calls(&self) -> u64 {
        self.malformed_calls
            .saturating_add(self.quote_refusals)
            .saturating_add(self.ceremony_refusals)
            .saturating_add(self.text_only_nudges)
    }

    fn harness_tax_denominator(&self) -> u64 {
        self.calls.saturating_add(self.text_only_nudges)
    }

    /// Harness tax per tool-call attempt (including text-only nudged turns); `None` when neither calls
    /// nor text-only nudges occurred.
    pub fn harness_tax_rate(&self) -> Option<f64> {
        ratio(self.harness_tax_calls(), self.harness_tax_denominator())
    }

    /// Human-readable summary of harness tax and repaired calls in `"{n} ({pct}%) tax, {repaired} repaired"`
    /// style (`"{n} (-) tax, {repaired} repaired"` when there are no calls or nudges).
    pub fn harness_tax_summary(&self) -> String {
        let tax = self.harness_tax_calls();
        match percent(tax, self.harness_tax_denominator()) {
            Some(pct) => format!("{tax} ({pct}%) tax, {} repaired", self.repaired_calls),
            None => format!("{tax} (-) tax, {} repaired", self.repaired_calls),
        }
    }

    /// Add the work of another session of the same mission (a worker, a verifier) to this one's.
    pub fn add(&mut self, other: &Scorecard) {
        self.steps = self.steps.saturating_add(other.steps);
        self.calls = self.calls.saturating_add(other.calls);
        self.malformed_calls = self.malformed_calls.saturating_add(other.malformed_calls);
        self.finish_calls = self.finish_calls.saturating_add(other.finish_calls);
        self.finish_refusals = self.finish_refusals.saturating_add(other.finish_refusals);
        self.quote_refusals = self.quote_refusals.saturating_add(other.quote_refusals);
        self.verifier_accepts = self.verifier_accepts.saturating_add(other.verifier_accepts);
        self.verifier_rejections = self.verifier_rejections.saturating_add(other.verifier_rejections);
        self.fresh_starts = self.fresh_starts.saturating_add(other.fresh_starts);
        self.hand_offs = self.hand_offs.saturating_add(other.hand_offs);
        self.asks = self.asks.saturating_add(other.asks);
        self.text_only_nudges = self.text_only_nudges.saturating_add(other.text_only_nudges);
        self.repaired_calls = self.repaired_calls.saturating_add(other.repaired_calls);
        self.ceremony_refusals = self.ceremony_refusals.saturating_add(other.ceremony_refusals);
        self.output_cuts = self.output_cuts.saturating_add(other.output_cuts);
        self.model_retries = self.model_retries.saturating_add(other.model_retries);
        self.prompt_tokens_total = self.prompt_tokens_total.saturating_add(other.prompt_tokens_total);
        self.cached_tokens_total = self.cached_tokens_total.saturating_add(other.cached_tokens_total);
        self.completion_tokens_total = self.completion_tokens_total.saturating_add(other.completion_tokens_total);
        self.verified_findings = self.verified_findings.saturating_add(other.verified_findings);
        self.child_incomplete = self.child_incomplete.saturating_add(other.child_incomplete);
        self.unrecorded |= other.unrecorded;
    }

    /// The card as one table row under [`COLUMNS`]. See the module contract.
    pub fn cells(&self) -> [String; 10] {
        let recorded = |known: String| if self.unrecorded { "?".to_string() } else { known };
        let judged = self.verifier_accepts.saturating_add(self.verifier_rejections);
        [
            self.steps.to_string(),
            self.steps_to_finish.map_or_else(|| "-".to_string(), |n| n.to_string()),
            self.calls.to_string(),
            match percent(self.malformed_calls, self.calls) {
                Some(pct) => format!("{} ({pct}%)", self.malformed_calls),
                None => "-".to_string(),
            },
            format!("{} of {}", self.finish_refusals, self.finish_calls),
            recorded(self.quote_refusals.to_string()),
            recorded(if judged == 0 { "-".to_string() } else { format!("{} of {judged}", self.verifier_accepts) }),
            self.fresh_starts.to_string(),
            self.hand_offs.to_string(),
            self.asks.to_string(),
        ]
    }
}

/// The headings of [`Scorecard::cells`], in its order.
pub const COLUMNS: [&str; 10] = [
    "steps",
    "to finish",
    "calls",
    "malformed",
    "finish refused",
    "quote refused",
    "verifier",
    "fresh starts",
    "hand offs",
    "asks",
];

fn ratio(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then(|| part as f64 / whole as f64)
}

/// `part` of `whole` in whole per cent, rounded to the nearest; `None` when `whole` is zero.
fn percent(part: u64, whole: u64) -> Option<u64> {
    (whole > 0).then(|| part.saturating_mul(100).saturating_add(whole / 2) / whole)
}

/// The scorecard of the session whose log `records` is.
pub fn score(records: &[Record]) -> Scorecard {
    let own_from =
        records.iter().rposition(|r| matches!(r.event, Event::SessionStart(_) | Event::Forked(_))).unwrap_or(0);
    let mut card = Scorecard::default();
    let mut saw_length_cut = false;
    for record in records.get(own_from..).unwrap_or_default() {
        match &record.event {
            Event::ModelRequest(q) => {
                saw_length_cut = false;
                if q.purpose == Purpose::Step {
                    card.steps = card.steps.saturating_add(1);
                }
            }
            Event::ModelResponse(resp) => {
                card.calls = card.calls.saturating_add(resp.tool_calls.len() as u64);
                let cut = resp.tool_calls.iter().filter(|c| !c.complete).count() as u64;
                card.malformed_calls = card.malformed_calls.saturating_add(cut);
                if resp.finish == FinishReason::Length {
                    card.output_cuts = card.output_cuts.saturating_add(1);
                    saw_length_cut = true;
                } else {
                    saw_length_cut = false;
                }
                card.model_retries = card.model_retries.saturating_add(u64::from(resp.attempts.saturating_sub(1)));
                card.prompt_tokens_total = card.prompt_tokens_total.saturating_add(resp.usage.prompt_tokens);
                card.cached_tokens_total = card.cached_tokens_total.saturating_add(resp.usage.cached_tokens);
                card.completion_tokens_total = card.completion_tokens_total.saturating_add(resp.usage.completion_tokens);
            }
            Event::ToolResult(t) => {
                if t.status == ToolStatus::Invalid {
                    card.malformed_calls = card.malformed_calls.saturating_add(1);
                }
                if t.meta.get(META_REPAIRED).and_then(Value::as_bool) == Some(true) {
                    card.repaired_calls = card.repaired_calls.saturating_add(1);
                }
                let refusal = t.meta.get(META_REFUSAL).and_then(Value::as_str);
                if refusal == Some(REFUSAL_QUOTE) {
                    card.quote_refusals = card.quote_refusals.saturating_add(1);
                } else if refusal == Some(REFUSAL_CEREMONY) {
                    card.ceremony_refusals = card.ceremony_refusals.saturating_add(1);
                }
                // The two exits that are not a finish: counted when the tool took them.
                if t.status == ToolStatus::Ok {
                    match t.name.as_str() {
                        "hand_off" => card.hand_offs = card.hand_offs.saturating_add(1),
                        "ask_for" => card.asks = card.asks.saturating_add(1),
                        _ => {}
                    }
                }
                if t.name != "finish" {
                    continue;
                }
                card.finish_calls = card.finish_calls.saturating_add(1);
                if t.status != ToolStatus::Ok {
                    card.finish_refusals = card.finish_refusals.saturating_add(1);
                    if refusal == Some(REFUSAL_VERIFIER) {
                        card.verifier_rejections = card.verifier_rejections.saturating_add(1);
                    }
                    continue;
                }
                match t.meta.get(META_VERIFIED).and_then(Value::as_bool) {
                    Some(true) => card.verifier_accepts = card.verifier_accepts.saturating_add(1),
                    Some(false) => {}
                    None => card.unrecorded = true,
                }
                if !card.finished {
                    card.finished = true;
                    card.steps_to_finish = Some(card.steps);
                }
            }
            Event::HarnessNote { note: NoteKind::OutputCut, .. } => {
                if saw_length_cut {
                    saw_length_cut = false;
                } else {
                    card.output_cuts = card.output_cuts.saturating_add(1);
                }
            }
            Event::HarnessNote { note: NoteKind::Nudge, text }
                if text.starts_with("Your reply ended without a tool call")
                    || text.starts_with("Your reply was empty") =>
            {
                card.text_only_nudges = card.text_only_nudges.saturating_add(1);
            }
            Event::ChildSettled(c)
                if matches!(
                    c.outcome,
                    ChildOutcome::BudgetExhausted | ChildOutcome::Stopped | ChildOutcome::Failed
                ) =>
            {
                card.child_incomplete = card.child_incomplete.saturating_add(1);
            }
            Event::Reweave(w) if w.evictions.iter().any(|e| e.action == EvictAction::Remove) => {
                card.fresh_starts = card.fresh_starts.saturating_add(1);
            }
            Event::Compaction(c) if c.reason == "fresh_start" => {
                card.fresh_starts = card.fresh_starts.saturating_add(1);
            }
            _ => {}
        }
    }
    card
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::event::{
        Author, Brief, Budget, ChildSettled, Eviction, Forked, ModelRequest, ModelResponse, Reweave, Termination,
        Timing, ToolCallRequest, ToolClass, ToolResult, Usage,
    };
    use crate::ids::{CallId, SessionId};
    use serde_json::{json, Map};

    fn rec(seq: u64, event: Event) -> Record {
        Record { seq, ts_ms: seq, author: Author::Harness, prev: String::new(), event }
    }

    fn request(purpose: Purpose) -> Event {
        Event::ModelRequest(ModelRequest {
            req_id: "r".into(),
            step: 1,
            epoch: 0,
            purpose,
            n_messages: 1,
            stable_hash: String::new(),
            hud: None,
            est_tokens: 0,
        })
    }

    /// A reply making one call per entry: its name and whether the call is complete.
    fn reply(calls: &[(&str, bool)]) -> Event {
        Event::ModelResponse(ModelResponse {
            req_id: "r".into(),
            text: String::new(),
            reasoning: String::new(),
            tool_calls: calls
                .iter()
                .map(|(name, complete)| ToolCallRequest {
                    call_id: CallId::from("c"),
                    name: (*name).into(),
                    arguments: "{}".into(),
                    complete: *complete,
                })
                .collect(),
            finish: FinishReason::ToolCalls,
            usage: Usage::default(),
            timing: Timing::default(),
            attempts: 1,
        })
    }

    fn result(name: &str, status: ToolStatus, meta: Value) -> Event {
        Event::ToolResult(ToolResult {
            exchanges: Vec::new(),
            call_id: CallId::from("c"),
            name: name.into(),
            status,
            text: String::new(),
            output: None,
            cut: false,
            class: ToolClass::State,
            meta: meta.as_object().cloned().unwrap_or_else(Map::new),
            duration_ms: 0,
            images: Vec::new(),
        })
    }

    fn numbered(events: Vec<Event>) -> Vec<Record> {
        events.into_iter().enumerate().map(|(i, e)| rec(i as u64, e)).collect()
    }

    /// One step: a request, a reply with one complete call, its result.
    fn step(name: &str, status: ToolStatus, meta: Value) -> Vec<Event> {
        vec![request(Purpose::Step), reply(&[(name, true)]), result(name, status, meta)]
    }

    #[test]
    fn an_empty_log_scores_nothing_and_has_no_rates() {
        let card = score(&[]);
        assert_eq!(card, Scorecard::default());
        assert_eq!(card.malformed_call_rate(), None);
        assert_eq!(card.verifier_accept_rate(), None);
        assert_eq!(card.steps_to_finish, None);
    }

    #[test]
    fn a_run_is_counted_record_by_record() {
        let mut events = Vec::new();
        events.extend(step("bash", ToolStatus::Ok, json!({})));
        // A call the tool's parameters refuse, and one the output limit cut: neither ran.
        events.extend(step("bash", ToolStatus::Invalid, json!({})));
        events.extend(vec![request(Purpose::Step), reply(&[("bash", true), ("edit", false)])]);
        events.push(result("bash", ToolStatus::Error, json!({})));
        // A quote that did not check, in `evidence` and in `finish`.
        events.extend(step("evidence", ToolStatus::Error, json!({ META_REFUSAL: REFUSAL_QUOTE })));
        events.extend(step("finish", ToolStatus::Error, json!({ META_REFUSAL: REFUSAL_QUOTE })));
        // A finish held for another reason, one its verifier rejected, and the fold that follows.
        events.extend(step("finish", ToolStatus::Error, json!({})));
        events.extend(step("finish", ToolStatus::Error, json!({ META_REFUSAL: REFUSAL_VERIFIER })));
        events.push(Event::Reweave(Reweave {
            epoch: 1,
            upto_seq: 0,
            evictions: vec![Eviction { seq: 3, action: EvictAction::Remove }],
            brief: String::new(),
            digest: None,
            reason: "finish not accepted".into(),
            before_tokens: 0,
            after_tokens_est: 0,
        }));
        // A digest request is not a step; a re-weave for size is not a fresh start.
        events.push(request(Purpose::Digest));
        events.push(Event::Reweave(Reweave {
            epoch: 2,
            upto_seq: 0,
            evictions: vec![Eviction { seq: 1, action: EvictAction::Drop }],
            brief: String::new(),
            digest: None,
            reason: "target".into(),
            before_tokens: 0,
            after_tokens_est: 0,
        }));
        events.extend(step("finish", ToolStatus::Ok, json!({ META_VERIFIED: true })));
        // Work after the result does not move `steps_to_finish`.
        events.extend(step("bash", ToolStatus::Ok, json!({})));
        let card = score(&numbered(events));
        assert_eq!(
            card,
            Scorecard {
                steps: 9,
                finished: true,
                steps_to_finish: Some(8),
                calls: 10,
                malformed_calls: 2,
                finish_calls: 4,
                finish_refusals: 3,
                quote_refusals: 2,
                verifier_accepts: 1,
                verifier_rejections: 1,
                fresh_starts: 1,
                hand_offs: 0,
                asks: 0,
                text_only_nudges: 0,
                repaired_calls: 0,
                ceremony_refusals: 0,
                output_cuts: 0,
                model_retries: 0,
                prompt_tokens_total: 0,
                cached_tokens_total: 0,
                completion_tokens_total: 0,
                verified_findings: 0,
                child_incomplete: 0,
                unrecorded: false,
            }
        );
        assert_eq!(card.malformed_call_rate(), Some(0.2));
        assert_eq!(card.verifier_accept_rate(), Some(0.5));
    }

    #[test]
    fn a_run_that_did_not_finish_is_censored_not_fast() {
        let mut events = step("bash", ToolStatus::Ok, json!({}));
        events.extend(step("finish", ToolStatus::Error, json!({})));
        let card = score(&numbered(events));
        assert!(!card.finished);
        assert_eq!((card.steps, card.steps_to_finish), (2, None));
        assert_eq!((card.finish_calls, card.finish_refusals), (1, 1));
        // No verifier judged anything: there is no rate, which is not a rate of zero.
        assert_eq!(card.verifier_accept_rate(), None);
        assert_eq!(card.malformed_call_rate(), Some(0.0));
    }

    #[test]
    fn a_delivery_without_a_verifier_is_no_verdict() {
        let card = score(&numbered(step("finish", ToolStatus::Ok, json!({ META_VERIFIED: false }))));
        assert!(card.finished && !card.unrecorded);
        assert_eq!((card.verifier_accepts, card.verifier_rejections), (0, 0));
        assert_eq!(card.verifier_accept_rate(), None);
    }

    #[test]
    fn a_log_without_the_recorded_facts_says_so() {
        let mut events = step("finish", ToolStatus::Error, json!({}));
        events.extend(step("finish", ToolStatus::Ok, json!({})));
        let card = score(&numbered(events));
        assert!(card.unrecorded && card.finished);
        assert_eq!(card.steps_to_finish, Some(2));
        assert_eq!(card.verifier_accept_rate(), None);
    }

    #[test]
    fn the_copied_prefix_of_a_fork_is_the_parents_work() {
        let mut events = step("bash", ToolStatus::Invalid, json!({}));
        events.extend(step("finish", ToolStatus::Error, json!({ META_REFUSAL: REFUSAL_QUOTE })));
        events.push(Event::Forked(Forked {
            session: SessionId::from("s-child"),
            parent: SessionId::from("s-lead"),
            upto_seq: 5,
            role: "worker".into(),
            termination: Termination::Explicit,
            budget: Budget::default(),
            brief: Brief::default(),
            contract: String::new(),
            allowed_tools: None,
            title: String::new(),
        }));
        events.extend(step("bash", ToolStatus::Ok, json!({})));
        events.extend(step("finish", ToolStatus::Ok, json!({ META_VERIFIED: false })));
        let card = score(&numbered(events));
        assert_eq!((card.steps, card.calls, card.malformed_calls, card.quote_refusals), (2, 2, 0, 0));
        assert_eq!((card.finish_calls, card.finish_refusals, card.steps_to_finish), (1, 0, Some(2)));
    }

    #[test]
    fn hand_offs_and_asks_are_counted_when_the_tool_took_them() {
        let mut events = step("hand_off", ToolStatus::Ok, json!({}));
        events.extend(step("hand_off", ToolStatus::Error, json!({})));
        events.extend(step("ask_for", ToolStatus::Ok, json!({})));
        events.extend(step("ask_for", ToolStatus::Ok, json!({})));
        events.extend(step("ask_for", ToolStatus::Invalid, json!({})));
        let card = score(&numbered(events));
        assert_eq!((card.hand_offs, card.asks, card.finish_calls, card.finished), (1, 2, 0, false));
        let mut total = Scorecard::default();
        total.add(&card);
        total.add(&card);
        assert_eq!((total.hand_offs, total.asks), (2, 4));
        // A card from a daemon that does not count them reads as zero.
        let old: Scorecard = serde_json::from_value(json!({
            "steps": 1, "finished": false, "steps_to_finish": null, "calls": 1, "malformed_calls": 0,
            "finish_calls": 0, "finish_refusals": 0, "quote_refusals": 0, "verifier_accepts": 0,
            "verifier_rejections": 0, "fresh_starts": 0, "unrecorded": false
        }))
        .unwrap();
        assert_eq!((old.hand_offs, old.asks), (0, 0));
    }

    #[test]
    fn adding_a_session_sums_its_work_and_keeps_the_result() {
        let mut lead = Scorecard {
            steps: 6,
            finished: true,
            steps_to_finish: Some(6),
            calls: 6,
            finish_calls: 2,
            finish_refusals: 1,
            verifier_accepts: 1,
            verifier_rejections: 1,
            fresh_starts: 1,
            ..Scorecard::default()
        };
        let worker = Scorecard {
            steps: 4,
            finished: true,
            steps_to_finish: Some(4),
            calls: 5,
            malformed_calls: 1,
            finish_calls: 2,
            finish_refusals: 1,
            quote_refusals: 1,
            ..Scorecard::default()
        };
        lead.add(&worker);
        assert_eq!((lead.steps, lead.calls, lead.malformed_calls), (10, 11, 1));
        assert_eq!((lead.finish_calls, lead.finish_refusals, lead.quote_refusals), (4, 2, 1));
        assert_eq!((lead.verifier_accepts, lead.verifier_rejections, lead.fresh_starts), (1, 1, 1));
        // The result is the lead's.
        assert_eq!((lead.finished, lead.steps_to_finish), (true, Some(6)));
        assert!(!lead.unrecorded);
        lead.add(&Scorecard { unrecorded: true, ..Scorecard::default() });
        assert!(lead.unrecorded && lead.verifier_accept_rate().is_none());
    }

    #[test]
    fn a_card_as_a_table_row() {
        let card = Scorecard {
            steps: 12,
            finished: true,
            steps_to_finish: Some(11),
            calls: 16,
            malformed_calls: 2,
            finish_calls: 3,
            finish_refusals: 2,
            quote_refusals: 4,
            verifier_accepts: 1,
            verifier_rejections: 1,
            fresh_starts: 1,
            hand_offs: 2,
            asks: 3,
            text_only_nudges: 1,
            repaired_calls: 2,
            ceremony_refusals: 1,
            output_cuts: 1,
            model_retries: 3,
            prompt_tokens_total: 1000,
            cached_tokens_total: 400,
            completion_tokens_total: 250,
            verified_findings: 2,
            child_incomplete: 2,
            unrecorded: false,
        };
        assert_eq!(card.cells(), ["12", "11", "16", "2 (13%)", "2 of 3", "4", "1 of 2", "1", "2", "3"]);
        assert_eq!(COLUMNS.len(), card.cells().len());
        // Nothing done: no rate, no finish to reach, no verdict. None of them reads as a zero.
        assert_eq!(Scorecard::default().cells(), ["0", "-", "0", "-", "0 of 0", "0", "-", "0", "0", "0"]);
        // What an old log does not record is unknown, not zero; what it does record is still shown.
        let old = Scorecard { unrecorded: true, ..card };
        assert_eq!(old.cells(), ["12", "11", "16", "2 (13%)", "2 of 3", "?", "?", "1", "2", "3"]);
        // The rate rounds to the nearest whole per cent.
        let rate = |malformed, calls| {
            Scorecard { malformed_calls: malformed, calls, ..Scorecard::default() }.cells()[3].clone()
        };
        assert_eq!(
            (rate(1, 3), rate(2, 3), rate(1, 200), rate(3, 3)),
            ("1 (33%)".into(), "2 (67%)".into(), "1 (1%)".into(), "3 (100%)".into())
        );
    }

    #[test]
    fn harness_tax_fields_rate_addition_and_summary() {
        // Text-only and empty reply nudges count; other nudges/notes do not.
        let mut events = vec![
            Event::HarnessNote {
                note: NoteKind::Nudge,
                text: "Your reply ended without a tool call, so nothing was delivered.".into(),
            },
            Event::HarnessNote {
                note: NoteKind::Nudge,
                text: "Your reply was empty, so nothing was delivered.".into(),
            },
            Event::HarnessNote { note: NoteKind::Nudge, text: "The call `bash` could not run: bad JSON.".into() },
            Event::HarnessNote { note: NoteKind::Info, text: "Your reply was empty".into() },
        ];
        // Repaired tool calls and ceremony refusals.
        events.extend(step("bash", ToolStatus::Ok, json!({ META_REPAIRED: true })));
        events.extend(step("bash", ToolStatus::Ok, json!({ META_REPAIRED: false })));
        events.extend(step("security_record", ToolStatus::Error, json!({ META_REFUSAL: REFUSAL_CEREMONY })));
        events.extend(step("evidence", ToolStatus::Error, json!({ META_REFUSAL: REFUSAL_QUOTE })));
        events.extend(step("bash", ToolStatus::Invalid, json!({})));
        let card = score(&numbered(events));
        assert_eq!(card.text_only_nudges, 2);
        assert_eq!(card.repaired_calls, 1);
        assert_eq!(card.ceremony_refusals, 1);
        assert_eq!(card.quote_refusals, 1);
        assert_eq!(card.malformed_calls, 1);
        assert_eq!(card.calls, 5);
        // 1 malformed + 1 quote + 1 ceremony + 2 text-only nudges = 5 out of (5 calls + 2 nudges) = 5/7 (~71%).
        assert_eq!(card.harness_tax_calls(), 5);
        assert!((card.harness_tax_rate().unwrap() - (5.0 / 7.0)).abs() < 1e-12);
        assert_eq!(card.harness_tax_summary(), "5 (71%) tax, 1 repaired");

        // Adding sums the 3 new fields cleanly.
        let mut combined = card.clone();
        combined.add(&card);
        assert_eq!((combined.text_only_nudges, combined.repaired_calls, combined.ceremony_refusals), (4, 2, 2));
        assert_eq!(combined.harness_tax_calls(), 10);
        assert_eq!(combined.harness_tax_summary(), "10 (71%) tax, 2 repaired");

        // Empty card has no rate and reads `-` for percentage.
        let empty = Scorecard::default();
        assert_eq!(empty.harness_tax_calls(), 0);
        assert_eq!(empty.harness_tax_rate(), None);
        assert_eq!(empty.harness_tax_summary(), "0 (-) tax, 0 repaired");

        // Deserializing older JSON without the new fields defaults them to 0.
        let legacy: Scorecard = serde_json::from_value(json!({
            "steps": 2, "finished": true, "steps_to_finish": 2, "calls": 2, "malformed_calls": 0,
            "finish_calls": 1, "finish_refusals": 0, "quote_refusals": 0, "verifier_accepts": 0,
            "verifier_rejections": 0, "fresh_starts": 0, "unrecorded": false
        }))
        .unwrap();
        assert_eq!((legacy.text_only_nudges, legacy.repaired_calls, legacy.ceremony_refusals), (0, 0, 0));
        assert_eq!(
            (
                legacy.output_cuts,
                legacy.model_retries,
                legacy.prompt_tokens_total,
                legacy.cached_tokens_total,
                legacy.completion_tokens_total,
                legacy.verified_findings,
                legacy.child_incomplete,
            ),
            (0, 0, 0, 0, 0, 0, 0)
        );
    }

    #[test]
    fn operational_fields_count_cuts_retries_tokens_and_incomplete_children_while_keeping_ten_columns() {
        assert_eq!(COLUMNS.len(), 10);
        let events = vec![
            // Step 1: Length cut + paired OutputCut note -> counted once, 2 retries (attempts=3), 1000 prompt / 400 cached.
            request(Purpose::Step),
            Event::ModelResponse(ModelResponse {
                req_id: "r1".into(),
                text: "cut".into(),
                reasoning: String::new(),
                tool_calls: vec![ToolCallRequest {
                    call_id: CallId::from("c1"),
                    name: "bash".into(),
                    arguments: "{\"cmd\":".into(),
                    complete: false,
                }],
                finish: FinishReason::Length,
                usage: Usage {
                    prompt_tokens: 1000,
                    cached_tokens: 400,
                    completion_tokens: 512,
                    reasoning_tokens: 0,
                },
                timing: Timing::default(),
                attempts: 3,
            }),
            Event::HarnessNote { note: NoteKind::OutputCut, text: "Output reached limit.".into() },
            // Step 2: normal response (attempts=1 -> 0 retries), 2000 prompt / 1100 cached, spawning children.
            request(Purpose::Step),
            Event::ModelResponse(ModelResponse {
                req_id: "r2".into(),
                text: String::new(),
                reasoning: String::new(),
                tool_calls: Vec::new(),
                finish: FinishReason::Stop,
                usage: Usage {
                    prompt_tokens: 2000,
                    cached_tokens: 1100,
                    completion_tokens: 64,
                    reasoning_tokens: 0,
                },
                timing: Timing::default(),
                attempts: 1,
            }),
            // Child settlements: Returned & Blocked are complete; BudgetExhausted, Stopped, Failed are incomplete.
            Event::ChildSettled(ChildSettled {
                child: SessionId::from("ch-1"),
                outcome: ChildOutcome::Returned,
                report: "ok".into(),
                full: None,
                usage: Usage::default(),
                steps: 3,
                inline: true,
            }),
            Event::ChildSettled(ChildSettled {
                child: SessionId::from("ch-2"),
                outcome: ChildOutcome::Blocked,
                report: "blocked".into(),
                full: None,
                usage: Usage::default(),
                steps: 2,
                inline: true,
            }),
            Event::ChildSettled(ChildSettled {
                child: SessionId::from("ch-3"),
                outcome: ChildOutcome::BudgetExhausted,
                report: "exhausted".into(),
                full: None,
                usage: Usage::default(),
                steps: 10,
                inline: true,
            }),
            Event::ChildSettled(ChildSettled {
                child: SessionId::from("ch-4"),
                outcome: ChildOutcome::Failed,
                report: "429".into(),
                full: None,
                usage: Usage::default(),
                steps: 0,
                inline: true,
            }),
            Event::ChildSettled(ChildSettled {
                child: SessionId::from("ch-5"),
                outcome: ChildOutcome::Stopped,
                report: "stopped".into(),
                full: None,
                usage: Usage::default(),
                steps: 1,
                inline: false,
            }),
        ];
        let card = score(&numbered(events));
        assert_eq!(card.output_cuts, 1);
        assert_eq!(card.model_retries, 2);
        assert_eq!(card.prompt_tokens_total, 3000);
        assert_eq!(card.cached_tokens_total, 1500);
        assert_eq!(card.completion_tokens_total, 576);
        assert_eq!(card.uncached_prompt_tokens(), 1500);
        assert_eq!(card.cache_hit_rate(), Some(0.5));
        assert_eq!(card.verified_findings, 0);
        assert_eq!(card.verified_findings_per_1m_uncached(), Some(0.0));
        assert_eq!(card.child_incomplete, 3);
        assert_eq!(card.cells().len(), COLUMNS.len());

        let mut total = card.clone();
        total.verified_findings = 3;
        total.add(&Scorecard { verified_findings: 2, ..card.clone() });
        assert_eq!(total.output_cuts, 2);
        assert_eq!(total.model_retries, 4);
        assert_eq!(total.prompt_tokens_total, 6000);
        assert_eq!(total.cached_tokens_total, 3000);
        assert_eq!(total.completion_tokens_total, 1152);
        assert_eq!(total.uncached_prompt_tokens(), 3000);
        assert_eq!(total.verified_findings, 5);
        assert_eq!(total.child_incomplete, 6);
        assert_eq!(Scorecard::default().cache_hit_rate(), None);
        assert_eq!(Scorecard::default().uncached_prompt_tokens(), 0);
        assert_eq!(Scorecard::default().verified_findings_per_1m_uncached(), None);
    }

    #[test]
    fn compute_efficiency_math_saturates_and_formats_cleanly() {
        // Zero uncached tokens -> None rate (never NaN/inf).
        let all_cached = Scorecard {
            prompt_tokens_total: 1000,
            cached_tokens_total: 1000,
            completion_tokens_total: 120,
            verified_findings: 2,
            ..Scorecard::default()
        };
        assert_eq!(all_cached.uncached_prompt_tokens(), 0);
        assert_eq!(all_cached.verified_findings_per_1m_uncached(), None);
        assert_eq!(all_cached.efficiency_summary(), "0 uncached prompt, 120 completion, 2 verified (-/1M uncached)");

        // Over-counted cached tokens saturate cleanly to 0.
        let over_cached = Scorecard {
            prompt_tokens_total: 500,
            cached_tokens_total: 900,
            ..Scorecard::default()
        };
        assert_eq!(over_cached.uncached_prompt_tokens(), 0);
        assert_eq!(over_cached.verified_findings_per_1m_uncached(), None);

        // 2 verified findings over 500,000 uncached prompt tokens => 4.0 findings / 1M uncached.
        let eff = Scorecard {
            prompt_tokens_total: 1_500_000,
            cached_tokens_total: 1_000_000,
            completion_tokens_total: 25_000,
            verified_findings: 2,
            ..Scorecard::default()
        };
        assert_eq!(eff.uncached_prompt_tokens(), 500_000);
        let rate = eff.verified_findings_per_1m_uncached().unwrap();
        assert!((rate - 4.0).abs() < 1e-12, "got {rate}");
        assert_eq!(
            eff.efficiency_summary(),
            "500000 uncached prompt, 25000 completion, 2 verified (4.00/1M uncached)"
        );

        // Round-trip JSON preserves new fields while legacy JSON defaults them to 0.
        let serialized = serde_json::to_value(&eff).unwrap();
        let decoded: Scorecard = serde_json::from_value(serialized).unwrap();
        assert_eq!(decoded, eff);
    }
}
