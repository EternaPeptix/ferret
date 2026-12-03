//! The ledger: typed mission state that must outlive any context window.
//!
//! This file defines the ops (what gets written to the journal) and the folded state (what readers
//! see). `LedgerState::fold` is the only reader of ops; nothing parses the generated Markdown.
//!
//! Authorship rules enforced by the runtime before an op is appended:
//! - `GoalSet`, `ConstraintAdd`, `ApprovalGrant`, `QuestionAnswer` come only from user input.
//! - `EvidenceAdd` is attested: the runtime confirms the cited tool call exists in the cited session
//!   log, copies the stored output's hash, and checks any quote verbatim. It also records the tool
//!   that produced the output and the output's [`EvidenceGrade`]; `kind` is `Execution` exactly when
//!   that grade is `Run`.

pub use crate::event::EvidenceGrade;
use crate::ids::{BlobId, CallId, SessionId};
use serde::{Deserialize, Serialize};

/// One journal entry's payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LedgerOp {
    /// The mission goal, in the user's words.
    GoalSet {
        text: String,
    },
    /// A standing instruction or prohibition from the user, verbatim.
    ConstraintAdd {
        text: String,
    },
    ConstraintRetire {
        id: String,
        reason: String,
    },
    /// Replace the plan with these steps (ids `p1`, `p2`, … are assigned in order).
    PlanSet {
        steps: Vec<String>,
    },
    PlanAdd {
        text: String,
    },
    PlanUpdate {
        id: String,
        status: StepStatus,
        /// How it was verified, or why it was dropped.
        #[serde(default)]
        note: String,
        #[serde(default)]
        evidence: Vec<String>,
    },
    /// A choice and why it was made.
    Decision {
        text: String,
        reason: String,
    },
    /// A structured reflection recorded while working.
    Reflection {
        /// What is ruled out, and why.
        ruled_out: String,
        /// The single best next route, and why.
        next_route: String,
        /// The evidence that would change the conclusion.
        would_change: String,
    },
    /// Something tried or considered that did not work, and why. Prevents retries of dead ends.
    DeadEnd {
        what: String,
        why: String,
        /// Asset ID or surface locator this dead end applies to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        surface: Option<String>,
        /// Claim ID this dead end arose from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_claim: Option<String>,
        /// Assumption that failed during exploration.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failed_assumption: Option<String>,
        /// Remaining gap or follow-up angle left open by this dead end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remaining_gap: Option<String>,
    },
    /// A statement that could reach a report.
    ClaimAdd {
        text: String,
        /// Assets (ids or locators of the security state) the claim is about; their hosts are the hosts it
        /// names (CONTRACTS-TRAFFIC-TARGETS F1). Not serialized when empty, so older entries keep their bytes.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        assets: Vec<String>,
        /// Prior claim or dead-end IDs this line of attack branches from.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        branches_from: Vec<String>,
        /// Prior claim or disposition IDs this claim challenges or rebuts.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        challenges: Vec<String>,
    },
    ClaimUpdate {
        id: String,
        status: ClaimStatus,
        #[serde(default)]
        note: String,
    },
    EvidenceAdd(EvidenceInput),
    /// Something owed: a running job, a child, an unanswered question, an unverified edit, a promise.
    ObligationOpen {
        kind: ObligationKind,
        text: String,
        #[serde(default)]
        reference: String,
    },
    ObligationSettle {
        id: String,
        outcome: String,
    },
    /// A user approval, verbatim, with what it covers.
    ApprovalGrant {
        text: String,
        scope: String,
    },
    ApprovalUse {
        id: String,
        used_for: String,
    },
    QuestionAsk {
        text: String,
        #[serde(default)]
        blocking: bool,
    },
    QuestionAnswer {
        id: String,
        answer: String,
    },
    /// The agent says the goal is met.
    FinishClaim {
        summary: String,
        #[serde(default)]
        evidence: Vec<String>,
    },
    FinishVerdict {
        claim: String,
        accepted: bool,
        #[serde(default)]
        objections: Vec<String>,
        #[serde(default)]
        verifier: Option<SessionId>,
    },
    /// The agent concludes that the goal is met (`supported`) or cannot be met as stated (`refuted`),
    /// citing execution evidence. `open` is never a write target and there is no way back to nothing.
    GoalMetSet {
        status: GoalMetStatus,
        #[serde(default)]
        note: String,
        #[serde(default)]
        evidence: Vec<String>,
    },
    /// A verifier did not accept the finish claim `finish`, so the conclusion it rested on no longer
    /// stands: the goal-met claim goes back to `open`. Written by the harness right after the verdict;
    /// no tool a model calls writes it.
    GoalReopen {
        finish: String,
    },
    /// The operator accepts the result short of the goal and the work may stop. Operator only.
    OperatorRelease {
        reason: String,
    },
    /// Network hosts the operator has authorized for this mission, one host per entry. Operator only.
    ScopeGrant {
        hosts: Vec<String>,
        #[serde(default)]
        note: Option<String>,
    },
    /// The operator withdraws one host of an earlier grant, exactly as it was granted (compared ignoring
    /// ASCII case). Operator only; refused when the host is not granted now. A later `ScopeGrant` of the
    /// same host grants it again.
    ScopeRevoke {
        host: String,
        reason: String,
    },
    /// Additive typed security observations; no change to existing op shapes.
    Security(crate::security_state::SecurityOp),
}

/// Where the goal-met claim stands. There is deliberately no `Withdrawn`: once concluded, the agent can
/// only move it to the other terminal state. Only a verifier's rejection of a finish reopens it
/// (`LedgerOp::GoalReopen`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalMetStatus {
    /// Not yet concluded.
    #[default]
    Open,
    /// The goal is met.
    Supported,
    /// The goal cannot be met as stated.
    Refuted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Todo,
    Doing,
    Done,
    Dropped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    Open,
    Supported,
    Refuted,
    Withdrawn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Something was run and its behaviour observed (grade `run`).
    Execution,
    /// Anything else: something was read, analysed, or looked up (grades `analysis`, `read`, `reference`).
    Static,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationKind {
    Job,
    Child,
    Question,
    UnverifiedEdit,
    Promise,
    /// An objection a finish verifier raised. Settled by execution evidence recorded after it.
    Objection,
}

/// What `evidence_add` records. `blob` and `attested` are filled in by the runtime, never by the model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceInput {
    /// Claim id this supports or undermines.
    pub claim: String,
    pub kind: EvidenceKind,
    pub supports: bool,
    pub session: SessionId,
    pub call_id: CallId,
    #[serde(default)]
    pub blob: Option<BlobId>,
    /// 1-based inclusive line range within the stored output.
    #[serde(default)]
    pub lines: Option<(u64, u64)>,
    /// Verbatim text from that range.
    #[serde(default)]
    pub quote: Option<String>,
    /// What this observation shows, and what it does not.
    pub note: String,
    #[serde(default)]
    pub attested: bool,
    /// Name of the tool whose output this quotes (`bash`, `dep_scan`, …). `None` in entries written before
    /// it was recorded. Not serialized when `None`, so an old entry's bytes, and its MAC, are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The output's grade (`event::EvidenceGrade::of` of the producing result). `None` in older entries;
    /// [`EvidenceInput::grade_or_kind`] then reads it from `kind`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<EvidenceGrade>,
}

impl EvidenceInput {
    /// The recorded grade; for an entry written before grades were recorded, the one its `kind` implies
    /// (`Run` for `Execution`, `Read` for `Static`).
    pub fn grade_or_kind(&self) -> EvidenceGrade {
        self.grade.unwrap_or(match self.kind {
            EvidenceKind::Execution => EvidenceGrade::Run,
            EvidenceKind::Static => EvidenceGrade::Read,
        })
    }

    /// How the views name where a record came from: `{grade} by {tool}` (`run by bash`, `analysis by
    /// dep_scan`), or `{grade}` alone when the tool was not recorded.
    pub fn source_label(&self) -> String {
        let grade = self.grade_or_kind().as_str();
        match self.tool.as_deref().filter(|t| !t.is_empty()) {
            Some(tool) => format!("{grade} by {tool}"),
            None => grade.to_string(),
        }
    }
}

/// One line of a mission journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Position in the journal, starting at 1.
    pub n: u64,
    pub ts_ms: u64,
    /// The session whose action produced this entry.
    pub session: SessionId,
    /// True when the entry came from user input rather than a model tool call.
    #[serde(default)]
    pub from_user: bool,
    #[serde(flatten)]
    pub op: LedgerOp,
    /// HMAC-SHA256 chain value (hex). See `journal`.
    pub mac: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constraint {
    pub id: String,
    pub text: String,
    pub retired: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub id: String,
    pub text: String,
    pub status: StepStatus,
    pub note: String,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub id: String,
    pub text: String,
    pub reason: String,
    pub n: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadEnd {
    pub id: String,
    pub what: String,
    pub why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_assumption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_gap: Option<String>,
    pub n: u64,
}

/// A structured reflection recorded while working: what is ruled out, the best next
/// route, and the evidence that would change the conclusion. Reflection is a
/// first-class record so that a stuck session externalizes its thinking instead of
/// silently looping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reflection {
    pub id: String,
    pub ruled_out: String,
    pub next_route: String,
    pub would_change: String,
    pub n: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub text: String,
    pub status: ClaimStatus,
    pub note: String,
    /// Evidence ids attached to this claim.
    pub evidence: Vec<String>,
    /// Assets the claim is about (CONTRACTS-TRAFFIC-TARGETS F1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<String>,
    /// Prior claim or dead-end IDs this line of attack branches from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches_from: Vec<String>,
    /// Prior claim or disposition IDs this claim challenges or rebuts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub challenges: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    #[serde(flatten)]
    pub input: EvidenceInput,
    pub n: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Obligation {
    pub id: String,
    pub kind: ObligationKind,
    pub text: String,
    pub reference: String,
    /// `None` while open.
    pub outcome: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub id: String,
    pub text: String,
    pub scope: String,
    /// What it was used for, once used.
    pub used_for: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub id: String,
    pub text: String,
    pub blocking: bool,
    pub answer: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishRecord {
    pub id: String,
    pub summary: String,
    pub evidence: Vec<String>,
    /// `None` until a verdict is recorded.
    pub accepted: Option<bool>,
    pub objections: Vec<String>,
    /// Its rejection reopened the goal-met claim (`GoalReopen`); a finish does so at most once. Absent
    /// in older snapshots.
    #[serde(default)]
    pub reopened_goal: bool,
}

/// The harness-held claim about whether the goal is met. A singleton, not one of `claims`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalMet {
    pub status: GoalMetStatus,
    pub note: String,
    /// Evidence ids cited for the current status.
    pub evidence: Vec<String>,
    /// Journal position of the entry that set the current status: 0 while open and never concluded, the
    /// position of the `GoalReopen` entry while open again after a rejected finish.
    pub n: u64,
}

impl GoalMet {
    /// Open again after a rejected finish, as opposed to never concluded.
    pub fn reopened(&self) -> bool {
        self.status == GoalMetStatus::Open && self.n > 0
    }
}

/// The operator's acceptance of the result short of the goal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub reason: String,
    /// Journal position of the release entry.
    pub n: u64,
}

/// One operator grant of network hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeGrantRecord {
    pub id: String,
    /// The hosts as written.
    pub hosts: Vec<String>,
    pub note: Option<String>,
    pub n: u64,
}

/// One operator withdrawal of a granted host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRevokeRecord {
    pub id: String,
    /// The host as it was granted.
    pub host: String,
    pub reason: String,
    pub n: u64,
}

/// The folded state of a mission. Ids are assigned by `fold`: constraints `k1…`, plan steps `p1…`,
/// decisions `d1…`, dead ends `x1…`, reflections `r1…`, claims `c1…`, evidence `e1…`, obligations `o1…`,
/// approvals `a1…`, questions `q1…`, finish claims `f1…`, scope grants `s1…`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerState {
    /// Security observations. Absent in older snapshots.
    #[serde(default)]
    pub security: crate::security_state::SecurityState,
    pub goal: Option<String>,
    pub constraints: Vec<Constraint>,
    pub plan: Vec<PlanStep>,
    pub decisions: Vec<Decision>,
    pub dead_ends: Vec<DeadEnd>,
    /// Reflections recorded by the `reflect` tool. Never blocks a finish and is never evicted.
    #[serde(default)]
    pub reflections: Vec<Reflection>,
    pub claims: Vec<Claim>,
    pub evidence: Vec<Evidence>,
    pub obligations: Vec<Obligation>,
    pub approvals: Vec<Approval>,
    pub questions: Vec<Question>,
    pub finishes: Vec<FinishRecord>,
    /// The goal-met claim: `None` until a goal is set, then `Open` or terminal.
    #[serde(default)]
    pub goal_met: Option<GoalMet>,
    /// The operator's release, if given. Never evicted.
    #[serde(default)]
    pub release: Option<Release>,
    /// Operator grants of network hosts, in order. Never evicted.
    #[serde(default)]
    pub scope_grants: Vec<ScopeGrantRecord>,
    /// Operator withdrawals of granted hosts, in order. Never evicted. Absent in older snapshots.
    #[serde(default)]
    pub scope_revokes: Vec<ScopeRevokeRecord>,
    /// The session that recorded each claim, in creation order (`claims[i]` was added by
    /// `claim_sessions[i]`). Kept so that a rule can be checked under the journal's append lock
    /// without a second read. Absent in older snapshots.
    #[serde(default)]
    pub claim_sessions: Vec<crate::ids::SessionId>,
    /// Number of entries folded.
    pub entries: u64,
}

// ---------------------------------------------------------------------------------------------
// CONTRACT.
// `Security` delegates validation/folding to `security_state`, whose contract defines its additive
// records. Security IDs never reuse existing ledger prefixes. The complete security state appears
// in generated Markdown; `security_query` exposes typed views. Coverage is checked by
// the runtime finish gate using `security.mandatory_open()`; legacy missions have no security assets.
//
// Ids are assigned by position: the i-th `ConstraintAdd` is `k{i}`, plan steps `p{i}` (a `PlanSet`
// REPLACES the plan: earlier steps not `Done` become `Dropped` with note "replaced by a new plan" and
// stay listed; numbering continues, it never restarts), decisions `d{i}`, dead ends `x{i}`, reflections `r{i}`, claims `c{i}`, evidence `e{i}`, obligations `o{i}`, approvals `a{i}`, questions `q{i}`, finish claims
// `f{i}`. `apply` never fails: an op that refers to an unknown id is ignored (validation happens
// before an op is written, in `validate`).
//
// `apply` effects beyond the obvious:
// - `EvidenceAdd` appends the evidence and adds its id to the claim's `evidence` list.
// - `ClaimUpdate`/`PlanUpdate` overwrite status and note; `PlanUpdate.evidence` is appended.
// - `QuestionAnswer` sets the answer; `ObligationSettle` sets the outcome; `ApprovalUse` sets
//   `used_for`; `ConstraintRetire` sets `retired`.
// - `FinishVerdict.claim` names a finish id; it sets `accepted` and `objections`.
//
// `validate(op, from_user)` returns `Err(message)` (a sentence telling the model what to do instead):
// - `GoalSet`, `ConstraintAdd`, `ConstraintRetire`, `ApprovalGrant`, `QuestionAnswer` require
//   `from_user`; the message says these record the operator's words and cannot be written by a tool
//   call;
// - any op naming an id that does not exist → message lists the ids that do exist for that kind;
// - `Reflection` requires each of `ruled_out`, `next_route` and `would_change` to be non-blank; it records
//   progress thinking and never blocks a finish;
// - `PlanSet` with no steps, or any empty/whitespace `text`/`what`/`summary` → refused;
// - `PlanUpdate` to `Done` requires a non-empty `note` or at least one evidence id, and every
//   evidence id must exist; to `Dropped` requires a non-empty `note`;
// - `ClaimUpdate` to `Supported` requires the claim to have at least one evidence record with
//   `supports == true` and `attested == true`; to `Refuted`/`Withdrawn` requires a non-empty note and
//   is refused while any `Active` structured `Finding` in `security.findings` links to that claim
//   (`claim == Some(&id)`), naming the `fn-…` IDs to withdraw or update first;
// - `LedgerState::claim_is_live(claim_id)` is `true` iff `claim_id` exists in `claims` and its status is
//   neither `Refuted` nor `Withdrawn`;
// - `EvidenceAdd` requires the claim id to exist and a non-empty `note`; when `grade` is present it must agree
//   with `kind` (`Execution` exactly when the grade is `Run`), else refused with a sentence saying the
//   harness recorded a grade that contradicts the kind (a harness fault, not the model's: nothing to fix
//   in the call). An entry without `grade` (written before grades were recorded) is not checked;
// - `ObligationSettle`/`ApprovalUse` on an already settled/used item → refused, saying so;
// - `FinishClaim` is refused while `open_items()` is not empty; the message lists every open item by
//   id and first 80 characters, and for each kind how to close it;
// - `FinishVerdict` may be written with either value of `from_user`; the finish id must exist and
//   must not have a verdict yet.
//
// Goal-met claim (`GoalMetSet`, model-authored). `LedgerState.goal_met` is `None` before any goal is
// set and `Open` from the `GoalSet` that sets one; it is a singleton and is not in `claims`, so
// `open_items()` never counts it. Its status is `Open`, `Supported` (the goal is met) or `Refuted` (the
// goal cannot be met as stated). There is NO withdrawn state: `Open` is never a write target (a
// `GoalMetSet` with `Open` is refused by `validate` and ignored by `apply`), so the model can move the
// claim toward a conclusion but never retract it. `validate` requires: a goal is set; the target is
// `Supported` or `Refuted`; a non-blank `note`; at least one named evidence id, every id existing, every
// one attested, supporting, and attached to a live claim (`claim_is_live`, not `Refuted` or `Withdrawn`);
// at least one of them of kind `Execution`, i.e. a run (a quote of analysis
// output, of a read, or of reference data alone is refused: run the target and cite the run). That refusal
// reads: `None of the cited evidence is a run: {labels}.`
// where `{labels}` is `LedgerState::evidence_labels` of the cited ids, then, for each grade present among
// them, in this order, one sentence: analysis → `Analysis output (a dependency scan, a decompilation,
// cross-references) describes the target without running it: analysis is not a run.`; read → `Reading
// source or a page does not show what the target does when it runs.`; reference → `Reference data (a CVE
// or advisory record) is about the world, not this target: a lookup is not a run.`; then `Run the target,
// record the run with `evidence`, and cite that record.` Once terminal it may be written again only with the OTHER
// terminal status and at least one execution evidence record added after the entry that set the current
// status (`GoalMet.n`); repeating the current status is refused. `apply` replaces status, note and
// evidence and records the entry position.
//
// Reopening (`GoalReopen { finish }`, harness-authored: no tool of a model writes it). The one way back
// to `Open`, and it is not a withdrawal by the agent: it records that a verifier did not accept the
// finish that rested on the conclusion. `validate` requires `finish` to exist, to be the LATEST finish
// claim, to have the verdict `accepted: false`, not to have reopened the goal before
// (`FinishRecord.reopened_goal`), and a goal-met claim that is `Supported` or `Refuted`. `apply` checks the
// same again (an entry that names anything else changes nothing, so a forged one cannot retract a
// conclusion), then sets the claim to `Open` with an empty note and evidence and `n` = the position of
// this entry, and marks the finish. A claim that is open again (`GoalMet::reopened`: `Open` with
// `n > 0`) may be concluded either way, but only citing at least one execution evidence record added
// after `n`: what was shown before the rejection cannot conclude it again. The brief shows it like any
// open goal; the Markdown adds where it was reopened.
//
// Operator release (`OperatorRelease`, `from_user` only): sets `LedgerState.release` (reason, entry
// position) once; refused for a model, with a blank reason, before a goal is set, or when already
// released. It does not touch `goal_met`: the views say "released by the operator (goal not established)".
//
// Scope grant (`ScopeGrant`, `from_user` only): appends a `ScopeGrantRecord` with id `s{i}` (the i-th
// grant; the letter `s` is used for nothing else). Hosts are kept as written and are not parsed; `validate`
// requires a non-empty list, no blank entry, and no entry containing whitespace or a comma (one host per
// entry). `granted_hosts()` returns every host granted so far, de-duplicated ignoring ASCII case, in
// first-seen order, leaving out a host revoked after the grant that named it (below). Release and grants
// are never evicted.
//
// Scope revoke (`ScopeRevoke{host, reason}`, `from_user` only): appends a `ScopeRevokeRecord` with id `v{i}`.
// `validate` refuses a blank or whitespace/comma host or reason, and a host that is not granted now (compared
// ignoring ASCII case, as the entry was written): the sentence lists the hosts granted now, and when a
// wildcard grant covers the host it names that grant and says to revoke it. A grant is live unless a revoke
// of the same host (ignoring case) has a later journal position (`n`) than the grant, so granting a host again
// after revoking it grants it again. Revokes are never evicted; the Markdown view lists them.
//
// `open_items()`: plan steps `Todo`/`Doing`; obligations with no outcome; claims with status `Open`;
// questions with `blocking` and no answer.
//
// Brief caps. The HUD is the last message of every request and is never cached, so every line of the
// brief is paid for again at every step; lists that only grow are capped (`BriefOpts`), and what a cap
// leaves out stays one `ledger` call away. Under `Plan:` every `Todo` and `Doing` step is listed, but of
// the `Done` steps only the last `opts.max_plan_done` (in plan order). Under `Open obligations:` every
// open `objection` (each one blocks `finish` and the HUD says to answer each) and, of the other open
// obligations, only the last `opts.max_obligations`. Under `Claims:` every `Open` claim, but of the settled ones
// (`Supported`, `Refuted`, `Withdrawn`) only the last `opts.max_claims` (in claim order). Listed items
// keep their order and their line format. When a cap leaves items out, the section starts, right under
// its heading, with the elision line `({N} older {what} not shown: {ids}; call `ledger` to read them)`,
// `{what}` being `done` (plan), `open` (obligations) or `settled` (claims), and `{ids}` the ids left out
// as runs: consecutive ids of one letter joined `{first}–{last}`, runs joined by `, ` (`p1–p11, p13`);
// with more than `ELISION_RUNS` (6) runs, the first 3, then `…`, then the last 3, so the line stays short
// however the ids interleave (`p1, p3, p5, …, p285, p287, p289`).
// Decisions and dead ends use the same line without a `{what}` (`(2 older not shown: d1–d2; …)`, as
// before). A cap of 0 lists none of those items. Defaults: `max_plan_done` 5, `max_claims` 10,
// `max_obligations` 20, `max_decisions` 12, `max_dead_ends` 20, `max_line` 400. The elision line sends the
// reader to `ledger`, so a caller whose reader holds no `ledger` tool uses `BriefOpts::uncapped()`:
// the defaults with `max_plan_done`, `max_claims` and `max_obligations` at `usize::MAX` (the brief as it
// was before the caps). Tests: the run limit with interleaved ids; objections never left out; `uncapped()`
// lists everything; each cap at,
// below and above its bound, the elision line with non-contiguous ids, open items never left out by the
// plan and claim caps, and the size of a long mission's brief (65 done steps, 74 claims) with and
// without the caps.
//
// `brief(opts)` renders the compact state text used in the HUD and after a re-weave, in this order,
// omitting empty sections: `Goal:` (full text), `Constraints:` (active only, verbatim), `Plan:` (one
// line per non-dropped step: `[x] p1 text — note` / `[>] doing` / `[ ] todo`), `Open obligations:`,
// `Claims:` (id, status, text, evidence labels), `Decisions:` (last `opts.max_decisions`),
// `Dead ends:` (last `opts.max_dead_ends`) — each of these two starts, right under its heading, with the
// line `(N older not shown: {first id}–{last id}, or the one id when N is 1; call `ledger` to read them)` when older items were left out —,
// `Approvals:` (unused ones, verbatim, with scope),
// `Unanswered questions:`. Right after `Goal:` (when a goal is set, or grants exist) comes a section of
// lines: `Goal status: open (not yet concluded)` / `Goal status: met — note (evidence: labels)` /
// `Goal status: cannot be met as stated — note (evidence: labels)`; when released `released by the operator
// (goal not established): reason`; and `authorized hosts: a, b, c` or `authorized hosts: none granted`.
// The reason and the hosts are the operator's words and are never cut. Evidence quotes are not included. Each line is cut at `opts.max_line`
// characters with `…`. The output is deterministic. Evidence "labels" (`evidence_labels(ids)`) name each id
// with where it came from, joined by `, `: `{id} {source_label}` (`e1 run by bash, e2 analysis by dep_scan`;
// `e3 run` for an older entry with no tool recorded), or the bare id when no such record exists. So the
// model sees, wherever its evidence is listed, which of it is a run.
//
// `render_markdown()` renders everything (all sections, all records including evidence with handle,
// line range and quote; an evidence record's bullet line reads `- {supports|undermines} the claim; kind:
// {kind}; grade: {grade_or_kind}; attested: {yes|no}`, and its source line is `- source: {tool}, session
// {session}, call {call}` when the tool is recorded and `- source: session {session}, call {call}` as before
// when not) as a Markdown document that begins with the line
// `<!-- generated from the mission journal; edits here are ignored -->`.
//
// `summarize(op)` of an `EvidenceAdd`: `evidence for {claim} ({supports|undermines}, {source_label}) from call
// {call}: {note}`.
//
// Tests required: id assignment incl. PlanSet replacement; every validate rule (accept and refuse);
// open_items; apply ignores unknown ids; fold == repeated apply; brief ordering/omission/cutting and
// determinism; markdown contains every record; serde round trip of every op variant. Evidence grades: an
// `EvidenceAdd` without `tool`/`grade` serializes to exactly the bytes it did before the fields existed
// and reads back with both `None`; one with them round-trips; `grade_or_kind`/`source_label` with and
// without a recorded grade and tool; a grade that contradicts `kind` is refused (both ways) and an absent
// one is not checked; a goal-met conclusion citing only analysis evidence is refused with a sentence that
// contains `analysis is not a run` and names the record as `e1 analysis by dep_scan`, citing only reference
// evidence names `a lookup is not a run`, citing analysis plus a read gives both sentences in order, and
// citing analysis plus a run is accepted; the brief's claim and goal-status lines carry the labels (an
// older entry shows `run`/`read` with no tool); markdown shows `grade:` and the tool; `summarize` shows the
// label.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenItems {
    /// Plan step ids not done or dropped.
    pub plan: Vec<String>,
    pub obligations: Vec<String>,
    /// Claim ids still `Open`.
    pub claims: Vec<String>,
    /// Blocking questions without an answer.
    pub questions: Vec<String>,
}

impl OpenItems {
    pub fn is_empty(&self) -> bool {
        self.plan.is_empty() && self.obligations.is_empty() && self.claims.is_empty() && self.questions.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BriefOpts {
    pub max_decisions: usize,
    pub max_dead_ends: usize,
    pub max_line: usize,
    /// `Done` plan steps listed (the last ones); `Todo` and `Doing` steps are always listed.
    pub max_plan_done: usize,
    /// Settled claims listed (the last ones); `Open` claims are always listed.
    pub max_claims: usize,
    /// Open obligations listed (the last ones); open objections are always listed.
    pub max_obligations: usize,
}

impl BriefOpts {
    /// The defaults with no cap on plan steps, claims or obligations: for a reader that cannot call
    /// `ledger` to read what an elision line would hide.
    pub fn uncapped() -> Self {
        Self { max_plan_done: usize::MAX, max_claims: usize::MAX, max_obligations: usize::MAX, ..Self::default() }
    }
}

impl Default for BriefOpts {
    fn default() -> Self {
        Self {
            max_decisions: 12,
            max_dead_ends: 20,
            max_line: 400,
            max_plan_done: 5,
            max_claims: 10,
            max_obligations: 20,
        }
    }
}

fn next_id(prefix: &str, len: usize) -> String {
    format!("{prefix}{}", len.saturating_add(1))
}

fn blank(s: &str) -> bool {
    s.trim().is_empty()
}

/// Cut `s` to at most `max` characters, ending in `…` when something was removed.
fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    if max > 0 {
        out.push('…');
    }
    out
}

/// A single-line, cut rendering of free text (newlines and runs of spaces collapse to one space).
fn line(s: &str, max: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    cut(&flat, max)
}

/// The first 80 characters of `s` on one line, followed by `…` when more follows.
fn preview(s: &str) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = flat.chars().take(80).collect();
    if flat.chars().count() > 80 {
        out.push('…');
    }
    out
}

fn ids<'a>(it: impl Iterator<Item = &'a str>) -> String {
    let v: Vec<&str> = it.collect();
    if v.is_empty() {
        "none".to_string()
    } else {
        v.join(", ")
    }
}

/// The most runs an elision line names; with more, the first half, `…` and the last half.
const ELISION_RUNS: usize = 6;

/// Splits an id into letter prefix and number (`p12` -> (`p`, 12)); `None` when the id has another shape.
fn id_parts(id: &str) -> Option<(&str, u64)> {
    let at = id.find(|c: char| c.is_ascii_digit())?;
    let (prefix, digits) = id.split_at(at);
    Some((prefix, digits.parse().ok()?))
}

/// The ids joined as runs: consecutive numbers of one letter prefix become `first–last`, a lone id stays
/// as it is, runs are joined by `, ` (`p1–p11, p13`).
fn id_runs<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    type Run<'a> = (&'a str, &'a str, Option<(&'a str, u64)>);
    let mut runs: Vec<Run> = Vec::new();
    for id in ids {
        let parts = id_parts(id);
        if let Some(run) = runs.last_mut() {
            if let (Some((prefix, n)), Some((last_prefix, last_n))) = (parts, run.2) {
                if prefix == last_prefix && last_n.checked_add(1) == Some(n) {
                    run.1 = id;
                    run.2 = parts;
                    continue;
                }
            }
        }
        runs.push((id, id, parts));
    }
    let runs: Vec<String> =
        runs.iter().map(|(a, b, _)| if a == b { (*a).to_string() } else { format!("{a}–{b}") }).collect();
    if runs.len() > ELISION_RUNS {
        let half = ELISION_RUNS / 2;
        let tail = runs.len().saturating_sub(half);
        let (first, last) = (runs.get(..half).unwrap_or_default(), runs.get(tail..).unwrap_or_default());
        return format!("{}, …, {}", first.join(", "), last.join(", "));
    }
    runs.join(", ")
}

/// The line that tells the brief's reader that older items were left out: it counts the hidden ids,
/// names them as runs and says where to read them. `what` qualifies "older" (`done`, `settled`, `open`;
/// empty for none). `None` when nothing is hidden.
fn elision<'a>(hidden: impl Iterator<Item = &'a str>, what: &str) -> Option<String> {
    let hidden: Vec<&str> = hidden.collect();
    if hidden.is_empty() {
        return None;
    }
    let what = if what.is_empty() { String::new() } else { format!(" {what}") };
    Some(format!(
        "({} older{what} not shown: {}; call `ledger` to read them)",
        hidden.len(),
        id_runs(hidden.iter().copied())
    ))
}

/// Applies a cap to `items`: those for which `capped` is false are always kept; of the others only the
/// last `keep` are. Returns (kept in order, left out in order).
fn cap_last<T>(items: Vec<&T>, capped: impl Fn(&T) -> bool, keep: usize) -> (Vec<&T>, Vec<&T>) {
    let total = items.iter().filter(|i| capped(i)).count();
    let mut skip = total.saturating_sub(keep);
    let (mut shown, mut hidden) = (Vec::new(), Vec::new());
    for item in items {
        if capped(item) && skip > 0 {
            skip -= 1;
            hidden.push(item);
        } else {
            shown.push(item);
        }
    }
    (shown, hidden)
}

/// Refusal text for an id that does not exist: names the ids that do.
fn no_such(kind: &str, id: &str, existing: String) -> String {
    if existing == "none" {
        format!(
            "There is no {kind} with id `{id}`: no {kind} has been recorded yet. Check the id against the ledger brief before using it."
        )
    } else {
        format!(
            "There is no {kind} with id `{id}`. Existing {kind} ids: {existing}. Use one of those ids exactly as written; ids are never renumbered."
        )
    }
}

fn user_only(what: &str) -> String {
    format!(
        "{what} records the operator's own words and cannot be written by a tool call. Do not try to record it yourself; if you need the operator to decide or confirm something, use ask_user and the runtime will record their answer."
    )
}

fn needs_text(what: &str, field: &str) -> String {
    format!("The {field} of {what} is empty. Write what you actually mean, in a sentence or more, and call it again.")
}

impl LedgerState {
    pub fn fold(entries: &[Entry]) -> LedgerState {
        let mut state = LedgerState::default();
        for entry in entries {
            state.apply(entry);
        }
        state
    }

    pub fn apply(&mut self, entry: &Entry) {
        self.entries = self.entries.saturating_add(1);
        let n = entry.n;
        match &entry.op {
            LedgerOp::Security(op) => self.security.apply(op, n, &entry.session),
            LedgerOp::GoalSet { text } => {
                self.goal = Some(text.clone());
                if self.goal_met.is_none() {
                    self.goal_met =
                        Some(GoalMet { status: GoalMetStatus::Open, note: String::new(), evidence: Vec::new(), n: 0 });
                }
            }
            LedgerOp::ConstraintAdd { text } => {
                let id = next_id("k", self.constraints.len());
                self.constraints.push(Constraint { id, text: text.clone(), retired: None });
            }
            LedgerOp::ConstraintRetire { id, reason } => {
                if let Some(c) = self.constraints.iter_mut().find(|c| &c.id == id) {
                    if c.retired.is_none() {
                        c.retired = Some(reason.clone());
                    }
                }
            }
            LedgerOp::PlanSet { steps } => {
                for step in &mut self.plan {
                    if matches!(step.status, StepStatus::Todo | StepStatus::Doing) {
                        step.status = StepStatus::Dropped;
                        step.note = "replaced by a new plan".to_string();
                    }
                }
                for text in steps {
                    self.push_step(text);
                }
            }
            LedgerOp::PlanAdd { text } => self.push_step(text),
            LedgerOp::PlanUpdate { id, status, note, evidence } => {
                if let Some(step) = self.plan.iter_mut().find(|p| &p.id == id) {
                    step.status = *status;
                    step.note = note.clone();
                    step.evidence.extend(evidence.iter().cloned());
                }
            }
            LedgerOp::Decision { text, reason } => {
                let id = next_id("d", self.decisions.len());
                self.decisions.push(Decision { id, text: text.clone(), reason: reason.clone(), n });
            }
            LedgerOp::Reflection { ruled_out, next_route, would_change } => {
                let id = next_id("r", self.reflections.len());
                self.reflections.push(Reflection {
                    id,
                    ruled_out: ruled_out.clone(),
                    next_route: next_route.clone(),
                    would_change: would_change.clone(),
                    n,
                });
            }
            LedgerOp::DeadEnd { what, why, surface, parent_claim, failed_assumption, remaining_gap } => {
                let id = next_id("x", self.dead_ends.len());
                self.dead_ends.push(DeadEnd {
                    id,
                    what: what.clone(),
                    why: why.clone(),
                    surface: surface.clone(),
                    parent_claim: parent_claim.clone(),
                    failed_assumption: failed_assumption.clone(),
                    remaining_gap: remaining_gap.clone(),
                    n,
                });
            }
            LedgerOp::ClaimAdd { text, assets, branches_from, challenges } => {
                let id = next_id("c", self.claims.len());
                self.claim_sessions.push(entry.session.clone());
                self.security.set_claim_status(&id, ClaimStatus::Open);
                self.claims.push(Claim {
                    id,
                    text: text.clone(),
                    status: ClaimStatus::Open,
                    note: String::new(),
                    evidence: Vec::new(),
                    assets: assets.clone(),
                    branches_from: branches_from.clone(),
                    challenges: challenges.clone(),
                });
            }
            LedgerOp::ClaimUpdate { id, status, note } => {
                if let Some(c) = self.claims.iter_mut().find(|c| &c.id == id) {
                    c.status = *status;
                    c.note = note.clone();
                    self.security.set_claim_status(id, *status);
                }
            }
            LedgerOp::EvidenceAdd(input) => {
                if let Some(claim) = self.claims.iter_mut().find(|c| c.id == input.claim) {
                    let id = next_id("e", self.evidence.len());
                    claim.evidence.push(id.clone());
                    self.evidence.push(Evidence { id, input: input.clone(), n });
                }
            }
            LedgerOp::ObligationOpen { kind, text, reference } => {
                let id = next_id("o", self.obligations.len());
                self.obligations.push(Obligation {
                    id,
                    kind: *kind,
                    text: text.clone(),
                    reference: reference.clone(),
                    outcome: None,
                });
            }
            LedgerOp::ObligationSettle { id, outcome } => {
                if let Some(o) = self.obligations.iter_mut().find(|o| &o.id == id) {
                    o.outcome = Some(outcome.clone());
                }
            }
            LedgerOp::ApprovalGrant { text, scope } => {
                let id = next_id("a", self.approvals.len());
                self.approvals.push(Approval { id, text: text.clone(), scope: scope.clone(), used_for: None });
            }
            LedgerOp::ApprovalUse { id, used_for } => {
                if let Some(a) = self.approvals.iter_mut().find(|a| &a.id == id) {
                    a.used_for = Some(used_for.clone());
                }
            }
            LedgerOp::QuestionAsk { text, blocking } => {
                let id = next_id("q", self.questions.len());
                self.questions.push(Question { id, text: text.clone(), blocking: *blocking, answer: None });
            }
            LedgerOp::QuestionAnswer { id, answer } => {
                if let Some(q) = self.questions.iter_mut().find(|q| &q.id == id) {
                    q.answer = Some(answer.clone());
                }
            }
            LedgerOp::FinishClaim { summary, evidence } => {
                let id = next_id("f", self.finishes.len());
                self.finishes.push(FinishRecord {
                    id,
                    summary: summary.clone(),
                    evidence: evidence.clone(),
                    accepted: None,
                    objections: Vec::new(),
                    reopened_goal: false,
                });
            }
            LedgerOp::FinishVerdict { claim, accepted, objections, .. } => {
                if let Some(f) = self.finishes.iter_mut().find(|f| &f.id == claim) {
                    f.accepted = Some(*accepted);
                    f.objections = objections.clone();
                }
            }
            LedgerOp::GoalMetSet { status, note, evidence } => {
                // `Open` is never a write target: ignoring it keeps a forged entry from retracting a conclusion.
                if *status != GoalMetStatus::Open {
                    if let Some(gm) = self.goal_met.as_mut() {
                        *gm = GoalMet { status: *status, note: note.clone(), evidence: evidence.clone(), n };
                    }
                }
            }
            LedgerOp::GoalReopen { finish } => {
                // Only the rejection of the latest finish reopens a conclusion, and only once: an entry that
                // names anything else changes nothing.
                let rejected = self
                    .finishes
                    .last_mut()
                    .filter(|f| &f.id == finish && f.accepted == Some(false) && !f.reopened_goal);
                let concluded = self.goal_met.as_mut().filter(|g| g.status != GoalMetStatus::Open);
                if let (Some(f), Some(gm)) = (rejected, concluded) {
                    f.reopened_goal = true;
                    *gm = GoalMet { status: GoalMetStatus::Open, note: String::new(), evidence: Vec::new(), n };
                }
            }
            LedgerOp::OperatorRelease { reason } => {
                if self.release.is_none() {
                    self.release = Some(Release { reason: reason.clone(), n });
                }
            }
            LedgerOp::ScopeGrant { hosts, note } => {
                let id = next_id("s", self.scope_grants.len());
                self.scope_grants.push(ScopeGrantRecord { id, hosts: hosts.clone(), note: note.clone(), n });
            }
            LedgerOp::ScopeRevoke { host, reason } => {
                let id = next_id("v", self.scope_revokes.len());
                self.scope_revokes.push(ScopeRevokeRecord { id, host: host.clone(), reason: reason.clone(), n });
            }
        }
    }

    /// Every host the operator has granted and not revoked since, de-duplicated (ignoring ASCII case) in
    /// first-seen order. A revoke withdraws the grants before it, not one made after it.
    pub fn granted_hosts(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for g in &self.scope_grants {
            for host in &g.hosts {
                let revoked = self.scope_revokes.iter().any(|r| r.n > g.n && r.host.eq_ignore_ascii_case(host));
                if !revoked && !out.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                    out.push(host.clone());
                }
            }
        }
        out
    }

    /// Whether `claim_id` names an existing claim whose status is `Open` or `Supported`
    /// (not `Refuted` or `Withdrawn`).
    pub fn claim_is_live(&self, claim_id: &str) -> bool {
        self.claims
            .iter()
            .find(|c| c.id == claim_id)
            .is_some_and(|c| !matches!(c.status, ClaimStatus::Refuted | ClaimStatus::Withdrawn))
    }

    fn push_step(&mut self, text: &str) {
        let id = next_id("p", self.plan.len());
        self.plan.push(PlanStep {
            id,
            text: text.to_string(),
            status: StepStatus::Todo,
            note: String::new(),
            evidence: Vec::new(),
        });
    }

    fn check_evidence_ids(&self, wanted: &[String], what: &str) -> Result<(), String> {
        for id in wanted {
            if !self.evidence.iter().any(|e| &e.id == id) {
                let mut msg = no_such("evidence record", id, ids(self.evidence.iter().map(|e| e.id.as_str())));
                msg.push_str(&format!(" Evidence ids are created by the `evidence` tool; record the evidence first, then cite its id in {what}."));
                return Err(msg);
            }
        }
        Ok(())
    }

    pub fn validate(&self, op: &LedgerOp, from_user: bool) -> Result<(), String> {
        match op {
            LedgerOp::Security(op) => self.security.validate(op, self)?,
            LedgerOp::GoalSet { text } => {
                if !from_user {
                    return Err(user_only("The goal"));
                }
                if blank(text) {
                    return Err(needs_text("the goal", "text"));
                }
            }
            LedgerOp::ConstraintAdd { text } => {
                if !from_user {
                    return Err(user_only("A constraint"));
                }
                if blank(text) {
                    return Err(needs_text("the constraint", "text"));
                }
            }
            LedgerOp::ConstraintRetire { id, reason } => {
                if !from_user {
                    return Err(user_only("Retiring a constraint"));
                }
                let Some(c) = self.constraints.iter().find(|c| &c.id == id) else {
                    return Err(no_such("constraint", id, ids(self.constraints.iter().map(|c| c.id.as_str()))));
                };
                if c.retired.is_some() {
                    return Err(format!("Constraint {id} is already retired; nothing to do."));
                }
                if blank(reason) {
                    return Err(needs_text("the retirement", "reason"));
                }
            }
            LedgerOp::PlanSet { steps } => {
                if steps.is_empty() {
                    return Err(
                        "A plan needs at least one step. List the steps you will take, in order, as the `steps` array."
                            .to_string(),
                    );
                }
                if steps.iter().any(|s| blank(s)) {
                    return Err(needs_text("a plan step", "text"));
                }
            }
            LedgerOp::PlanAdd { text } => {
                if blank(text) {
                    return Err(needs_text("the plan step", "text"));
                }
            }
            LedgerOp::PlanUpdate { id, status, note, evidence } => {
                if !self.plan.iter().any(|p| &p.id == id) {
                    return Err(no_such("plan step", id, ids(self.plan.iter().map(|p| p.id.as_str()))));
                }
                self.check_evidence_ids(evidence, "`plan`")?;
                match status {
                    StepStatus::Done if blank(note) && evidence.is_empty() => {
                        return Err(format!(
                            "Plan step {id} cannot be marked done without saying how it was verified. Call `plan` again with a `note` describing the check you ran and what it showed, or with `evidence` ids from the `evidence` tool."
                        ));
                    }
                    StepStatus::Dropped if blank(note) => {
                        return Err(format!(
                            "Plan step {id} cannot be dropped without a reason. Call `plan` again with a `note` saying why the step is no longer needed."
                        ));
                    }
                    _ => {}
                }
            }
            LedgerOp::Decision { text, reason } => {
                if blank(text) {
                    return Err(needs_text("the decision", "text"));
                }
                // Named as the `note` tool names them: a decision's reason is `why`, a dead end's what is `text`.
                if blank(reason) {
                    return Err(needs_text("the decision", "`why`"));
                }
            }
            LedgerOp::Reflection { ruled_out, next_route, would_change } => {
                if blank(ruled_out) {
                    return Err(needs_text("the reflection", "`ruled_out`"));
                }
                if blank(next_route) {
                    return Err(needs_text("the reflection", "`next_route`"));
                }
                if blank(would_change) {
                    return Err(needs_text("the reflection", "`would_change`"));
                }
            }
            LedgerOp::DeadEnd { what, why, .. } => {
                if blank(what) {
                    return Err(needs_text("the dead end", "`text`"));
                }
                if blank(why) {
                    return Err(needs_text("the dead end", "`why`"));
                }
            }
            LedgerOp::ClaimAdd { text, .. } => {
                if blank(text) {
                    return Err(needs_text("the claim", "text"));
                }
            }
            LedgerOp::ClaimUpdate { id, status, note } => {
                let Some(claim) = self.claims.iter().find(|c| &c.id == id) else {
                    return Err(no_such("claim", id, ids(self.claims.iter().map(|c| c.id.as_str()))));
                };
                match status {
                    ClaimStatus::Supported => {
                        let backed = self
                            .evidence
                            .iter()
                            .any(|e| e.input.claim == claim.id && e.input.supports && e.input.attested);
                        if !backed {
                            return Err(format!(
                                "Claim {id} cannot be marked supported: it has no attested evidence that supports it. Run or read something that shows it, then call `evidence` with claim {id}, the `out:` handle of that output, the line range `start` and `end`, and a `quote` copied from those lines; evidence the harness did not witness does not count. Then call `claim` again with `id`."
                            ));
                        }
                    }
                    ClaimStatus::Refuted | ClaimStatus::Withdrawn => {
                        let label = if *status == ClaimStatus::Refuted { "refuted" } else { "withdrawn" };
                        if blank(note) {
                            return Err(format!(
                                "Claim {id} cannot be marked {label} without a note. Call claim_update again with a `note` saying what showed it false or why you are withdrawing it."
                            ));
                        }
                        let linked: Vec<&str> = self
                            .security
                            .findings
                            .values()
                            .filter(|f| {
                                f.status == crate::security_state::FindingStatus::Active
                                    && f.claim.as_deref() == Some(id.as_str())
                            })
                            .map(|f| f.id.as_str())
                            .collect();
                        if !linked.is_empty() {
                            return Err(format!(
                                "Claim {id} cannot be marked {label} while active security finding {} links to it. Withdraw or update {} with `security_record` (`finding_update` with `status: \"withdrawn\"`) first, then update claim {id}.",
                                linked.join(", "),
                                linked.join(", "),
                            ));
                        }
                    }
                    ClaimStatus::Open => {}
                }
            }
            LedgerOp::EvidenceAdd(input) => {
                if !self.claims.iter().any(|c| c.id == input.claim) {
                    return Err(no_such("claim", &input.claim, ids(self.claims.iter().map(|c| c.id.as_str())))
                        + " Add the claim with `claim` first, then attach evidence to it.");
                }
                if blank(&input.note) {
                    return Err(needs_text("the evidence", "note")
                        + " Say what the observation shows and what it does not show.");
                }
                if let Some(grade) = input.grade {
                    if (grade == EvidenceGrade::Run) != (input.kind == EvidenceKind::Execution) {
                        return Err(format!(
                            "The harness recorded the grade {} for this evidence, which contradicts its kind ({}). This is a fault in the harness, not in your call: there is nothing to change in it. Report it to the operator and carry on with other work.",
                            grade.as_str(),
                            if input.kind == EvidenceKind::Execution { "execution" } else { "static" }
                        ));
                    }
                }
            }
            LedgerOp::ObligationOpen { text, .. } => {
                if blank(text) {
                    return Err(needs_text("the obligation", "text"));
                }
            }
            LedgerOp::ObligationSettle { id, outcome } => {
                let Some(o) = self.obligations.iter().find(|o| &o.id == id) else {
                    return Err(no_such("obligation", id, ids(self.obligations.iter().map(|o| o.id.as_str()))));
                };
                if let Some(prev) = &o.outcome {
                    return Err(format!(
                        "Obligation {id} is already settled (outcome: {}). Records are never edited.",
                        line(prev, 120)
                    ));
                }
                if blank(outcome) {
                    return Err(needs_text("the settlement", "outcome"));
                }
            }
            LedgerOp::ApprovalGrant { text, scope } => {
                if !from_user {
                    return Err(user_only("An approval"));
                }
                if blank(text) {
                    return Err(needs_text("the approval", "text"));
                }
                if blank(scope) {
                    return Err(needs_text("the approval", "scope"));
                }
            }
            LedgerOp::ApprovalUse { id, used_for } => {
                let Some(a) = self.approvals.iter().find(|a| &a.id == id) else {
                    return Err(no_such("approval", id, ids(self.approvals.iter().map(|a| a.id.as_str()))));
                };
                if let Some(prev) = &a.used_for {
                    return Err(format!(
                        "Approval {id} was already used (for: {}). An approval covers one use; if you need to do this again, ask the operator with ask_user.",
                        line(prev, 120)
                    ));
                }
                if blank(used_for) {
                    return Err(needs_text("the approval use", "used_for"));
                }
            }
            LedgerOp::QuestionAsk { text, .. } => {
                if blank(text) {
                    return Err(needs_text("the question", "text"));
                }
            }
            LedgerOp::QuestionAnswer { id, answer } => {
                if !from_user {
                    return Err(user_only("An answer to a question"));
                }
                if !self.questions.iter().any(|q| &q.id == id) {
                    return Err(no_such("question", id, ids(self.questions.iter().map(|q| q.id.as_str()))));
                }
                if blank(answer) {
                    return Err(needs_text("the answer", "answer"));
                }
            }
            LedgerOp::FinishClaim { summary, evidence } => {
                if blank(summary) {
                    return Err(needs_text("the finish claim", "summary"));
                }
                self.check_evidence_ids(evidence, "the finish claim")?;
                let open = self.open_items();
                if !open.is_empty() {
                    return Err(self.open_items_refusal(&open));
                }
                let uncovered = self.security.mandatory_open();
                if self.release.is_none() && !uncovered.is_empty() {
                    return Err(format!(
                        "Cannot finish yet: mandatory security coverage is untested for {}. Use security_record coverage_set to cite attested test evidence or defer each asset with a reason, then finish again.",
                        uncovered.join(", ")
                    ));
                }
            }
            LedgerOp::FinishVerdict { claim, accepted, .. } => {
                let Some(f) = self.finishes.iter().find(|f| &f.id == claim) else {
                    return Err(no_such("finish claim", claim, ids(self.finishes.iter().map(|f| f.id.as_str()))));
                };
                if let Some(acc) = f.accepted {
                    return Err(format!(
                        "Finish claim {claim} already has a verdict ({}). Verdicts are final; a new finish claim gets its own verdict.",
                        if acc { "accepted" } else { "rejected" }
                    ));
                }
                if *accepted && self.release.is_none() && !self.security.mandatory_open().is_empty() {
                    return Err("Cannot accept the finish: mandatory security coverage became untested during verification. Record test evidence or a reasoned deferral before finishing again.".into());
                }
            }
            LedgerOp::GoalMetSet { status, note, evidence } => self.validate_goal_met(*status, note, evidence)?,
            LedgerOp::GoalReopen { finish } => {
                let Some(f) = self.finishes.iter().find(|f| &f.id == finish) else {
                    return Err(no_such("finish claim", finish, ids(self.finishes.iter().map(|f| f.id.as_str()))));
                };
                if f.accepted != Some(false) {
                    return Err(format!(
                        "Finish claim {finish} was not rejected by a verifier, so it does not reopen the goal. Only a rejected finish does."
                    ));
                }
                if self.finishes.last().map(|l| l.id.as_str()) != Some(finish.as_str()) {
                    return Err(format!(
                        "Finish claim {finish} is not the latest finish claim. Only the latest one, once rejected, reopens the goal."
                    ));
                }
                if f.reopened_goal {
                    return Err(format!(
                        "Finish claim {finish} already reopened the goal. A rejection reopens it once."
                    ));
                }
                if self.goal_met.as_ref().is_none_or(|g| g.status == GoalMetStatus::Open) {
                    return Err(
                        "There is no conclusion about the goal to reopen: the goal is not set, or it is already open."
                            .to_string(),
                    );
                }
            }
            LedgerOp::OperatorRelease { reason } => {
                if !from_user {
                    return Err(user_only("A release"));
                }
                if self.goal.is_none() {
                    return Err(
                        "There is no goal to release the mission from: no goal has been set yet. Set the goal first."
                            .to_string(),
                    );
                }
                if let Some(r) = &self.release {
                    return Err(format!(
                        "The mission was already released (reason: {}). Records are never edited.",
                        line(&r.reason, 120)
                    ));
                }
                if blank(reason) {
                    return Err(needs_text("the release", "reason"));
                }
            }
            LedgerOp::ScopeRevoke { host, reason } => {
                if !from_user {
                    return Err(user_only("A network scope revoke"));
                }
                if blank(host) || host.chars().any(|c| c.is_whitespace() || c == ',') {
                    return Err(format!("The host entry `{host}` is blank or contains whitespace or a comma. Give the one host to revoke, exactly as it was granted."));
                }
                if blank(reason) {
                    return Err(needs_text("a scope revoke", "reason"));
                }
                let granted = self.granted_hosts();
                if !granted.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                    let covering = granted.iter().find(|g| {
                        g.strip_prefix("*.").is_some_and(|suffix| {
                            let h = host.to_ascii_lowercase();
                            let h = h.rsplit_once(':').map_or(h.as_str(), |(n, _)| n);
                            h.len() > suffix.len() && h.ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
                        })
                    });
                    let now = if granted.is_empty() {
                        "no host is granted now".to_string()
                    } else {
                        format!("granted now: {}", granted.join(", "))
                    };
                    return Err(match covering {
                        Some(g) => format!("The host `{host}` is not granted by itself; the grant `{g}` covers it. Revoke `{g}` (a revoke names a grant exactly as it was written), then grant the hosts that should stay. ({now})"),
                        None => format!("The host `{host}` is not granted, so there is nothing to revoke ({now}). Write the host exactly as it was granted."),
                    });
                }
            }
            LedgerOp::ScopeGrant { hosts, .. } => {
                if !from_user {
                    return Err(user_only("A network scope grant"));
                }
                if hosts.is_empty() {
                    return Err("A scope grant needs at least one host. List the hosts to authorize in `hosts`, one host per entry.".to_string());
                }
                for h in hosts {
                    if blank(h) {
                        return Err(needs_text("a scope grant host", "entry"));
                    }
                    if h.chars().any(|c| c.is_whitespace() || c == ',') {
                        return Err(format!(
                            "The host entry `{h}` contains whitespace or a comma. Give one host per entry in `hosts`, for example [\"a.example\", \"b.example\"]."
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// The rules for writing the goal-met claim (see CONTRACT).
    fn validate_goal_met(&self, status: GoalMetStatus, note: &str, evidence: &[String]) -> Result<(), String> {
        if self.release.is_none() && !self.security.mandatory_open().is_empty() {
            return Err("Mandatory security coverage remains untested. Record test evidence or defer every mandatory asset with a reason before concluding the goal.".into());
        }
        let Some(current) = &self.goal_met else {
            return Err(
                "There is no goal yet, so there is nothing to conclude. The operator sets the goal; wait for it."
                    .to_string(),
            );
        };
        if status == GoalMetStatus::Open {
            return Err("The goal-met status can only be set to supported (the goal is met) or refuted (the goal cannot be met as stated); it cannot be reopened or withdrawn. Run the target, record the run with `evidence`, then conclude.".to_string());
        }
        if current.status == status {
            return Err(format!(
                "The goal is already recorded as {}. Change it only to the other conclusion, with new execution evidence recorded after that.",
                goal_met_label(status)
            ));
        }
        if blank(note) {
            return Err(needs_text("the goal-met conclusion", "note") + " Say what the evidence shows about the goal.");
        }
        if evidence.is_empty() {
            return Err("The goal-met conclusion needs evidence. Run the target, record the run with the `evidence` tool, and cite its id in `evidence`.".to_string());
        }
        self.check_evidence_ids(evidence, "the goal-met conclusion")?;
        let cited: Vec<&Evidence> = self.evidence.iter().filter(|e| evidence.contains(&e.id)).collect();
        if let Some(e) = cited.iter().find(|e| !(e.input.supports && e.input.attested)) {
            return Err(format!(
                "Evidence {} is not attested evidence that supports the conclusion, so it cannot back it. Cite only attested, supporting evidence records.",
                e.id
            ));
        }
        if let Some(e) = cited.iter().find(|e| !self.claim_is_live(&e.input.claim)) {
            return Err(format!(
                "Evidence {} belongs to claim {}, which was refuted or withdrawn, so it cannot back the goal-met conclusion. Cite attested, supporting execution evidence on an open or supported claim.",
                e.id, e.input.claim
            ));
        }
        let executed: Vec<&&Evidence> = cited.iter().filter(|e| e.input.kind == EvidenceKind::Execution).collect();
        if executed.is_empty() {
            let mut m = format!("None of the cited evidence is a run: {}.", self.evidence_labels(evidence));
            let has = |g: EvidenceGrade| cited.iter().any(|e| e.input.grade_or_kind() == g);
            if has(EvidenceGrade::Analysis) {
                m.push_str(" Analysis output (a dependency scan, a decompilation, cross-references) describes the target without running it: analysis is not a run.");
            }
            if has(EvidenceGrade::Read) {
                m.push_str(" Reading source or a page does not show what the target does when it runs.");
            }
            if has(EvidenceGrade::Reference) {
                m.push_str(" Reference data (a CVE or advisory record) is about the world, not this target: a lookup is not a run.");
            }
            m.push_str(" Run the target, record the run with `evidence`, and cite that record.");
            return Err(m);
        }
        if current.status != GoalMetStatus::Open && !executed.iter().any(|e| e.n > current.n) {
            return Err(format!(
                "The goal is recorded as {}. To change it, run the target again and cite execution evidence recorded after that conclusion (entry {}).",
                goal_met_label(current.status),
                current.n
            ));
        }
        // Open again after a rejected finish: what was shown before the rejection did not hold up.
        if current.reopened() && !executed.iter().any(|e| e.n > current.n) {
            return Err(format!(
                "The goal is open again: a check did not accept the earlier result (entry {}), so runs recorded before that cannot conclude it. Run the target again, record the run with `evidence`, and cite that new record.",
                current.n
            ));
        }
        Ok(())
    }

    fn open_items_refusal(&self, open: &OpenItems) -> String {
        let mut out = String::from(
            "Cannot finish yet: the ledger still has open items. Close each one, then call finish again.\n",
        );
        if !open.plan.is_empty() {
            out.push_str("Plan steps still todo or doing (close with `plan`: status done with a note saying how it was verified or with evidence ids, or status dropped with a note saying why):\n");
            for id in &open.plan {
                if let Some(p) = self.plan.iter().find(|p| &p.id == id) {
                    out.push_str(&format!("- {} {}\n", p.id, preview(&p.text)));
                }
            }
        }
        if !open.obligations.is_empty() {
            out.push_str("Obligations with no outcome (wait for the job or agent to report, or stop it):\n");
            for id in &open.obligations {
                if let Some(o) = self.obligations.iter().find(|o| &o.id == id) {
                    out.push_str(&format!("- {} {}\n", o.id, preview(&o.text)));
                }
            }
        }
        if !open.claims.is_empty() {
            out.push_str("Claims still open (close with `claim` and `id`: supported once `evidence` has attached attested supporting evidence, or refuted/withdrawn with a note):\n");
            for id in &open.claims {
                if let Some(c) = self.claims.iter().find(|c| &c.id == id) {
                    out.push_str(&format!("- {} {}\n", c.id, preview(&c.text)));
                }
            }
        }
        if !open.questions.is_empty() {
            out.push_str("Blocking questions without an answer (only the operator can answer them; use ask_user to wait for the answer, do not finish around them):\n");
            for id in &open.questions {
                if let Some(q) = self.questions.iter().find(|q| &q.id == id) {
                    out.push_str(&format!("- {} {}\n", q.id, preview(&q.text)));
                }
            }
        }
        out.truncate(out.trim_end().len());
        out
    }

    pub fn open_items(&self) -> OpenItems {
        OpenItems {
            plan: self
                .plan
                .iter()
                .filter(|p| matches!(p.status, StepStatus::Todo | StepStatus::Doing))
                .map(|p| p.id.clone())
                .collect(),
            obligations: self.obligations.iter().filter(|o| o.outcome.is_none()).map(|o| o.id.clone()).collect(),
            claims: self.claims.iter().filter(|c| c.status == ClaimStatus::Open).map(|c| c.id.clone()).collect(),
            questions: self
                .questions
                .iter()
                .filter(|q| q.blocking && q.answer.is_none())
                .map(|q| q.id.clone())
                .collect(),
        }
    }

    /// The evidence ids `ids` named with where each came from, joined by `, `: `{id} {source_label}`, or the
    /// bare id when there is no such record (see CONTRACT, brief).
    pub fn evidence_labels(&self, ids: &[String]) -> String {
        ids.iter()
            .map(|id| match self.evidence.iter().find(|e| &e.id == id) {
                Some(e) => format!("{id} {}", e.input.source_label()),
                None => id.clone(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Compact state text for the HUD and for re-weaves. Goal, constraints and approvals are the
    /// operator's words and are never cut; every other line is cut at `opts.max_line`.
    pub fn brief(&self, opts: &BriefOpts) -> String {
        let max = opts.max_line;
        let mut sections: Vec<String> = Vec::new();

        if let Some(goal) = &self.goal {
            sections.push(format!("Goal: {goal}"));
        }

        if self.goal.is_some() || !self.scope_grants.is_empty() || !self.scope_revokes.is_empty() {
            let mut s = String::new();
            if let Some(gm) = &self.goal_met {
                if gm.status == GoalMetStatus::Open {
                    s.push_str("Goal status: open (not yet concluded)");
                } else {
                    let mut l = format!("Goal status: {}", goal_met_label(gm.status));
                    if !blank(&gm.note) {
                        l.push_str(&format!(" — {}", gm.note));
                    }
                    if !gm.evidence.is_empty() {
                        l.push_str(&format!(" (evidence: {})", self.evidence_labels(&gm.evidence)));
                    }
                    s.push_str(&line(&l, max));
                }
            }
            if let Some(r) = &self.release {
                if !s.is_empty() {
                    s.push('\n');
                }
                s.push_str(&format!("released by the operator (goal not established): {}", r.reason));
            }
            if !s.is_empty() {
                s.push('\n');
            }
            s.push_str(&authorized_hosts_line(&self.granted_hosts()));
            sections.push(s);
        }

        let active: Vec<&Constraint> = self.constraints.iter().filter(|c| c.retired.is_none()).collect();
        if !active.is_empty() {
            let mut s = String::from("Constraints:");
            for c in active {
                s.push_str(&format!("\n- {}: {}", c.id, c.text));
            }
            sections.push(s);
        }

        let steps: Vec<&PlanStep> = self.plan.iter().filter(|p| p.status != StepStatus::Dropped).collect();
        let (steps, steps_hidden) = cap_last(steps, |p| p.status == StepStatus::Done, opts.max_plan_done);
        if !steps.is_empty() || !steps_hidden.is_empty() {
            let mut s = String::from("Plan:");
            if let Some(hidden) = elision(steps_hidden.iter().map(|p| p.id.as_str()), "done") {
                s.push('\n');
                s.push_str(&hidden);
            }
            for p in steps {
                let mark = match p.status {
                    StepStatus::Done => "[x]",
                    StepStatus::Doing => "[>]",
                    _ => "[ ]",
                };
                let mut l = format!("{mark} {} {}", p.id, p.text);
                if !blank(&p.note) {
                    l.push_str(&format!(" — {}", p.note));
                }
                s.push('\n');
                s.push_str(&line(&l, max));
            }
            sections.push(s);
        }

        let obligations: Vec<&Obligation> = self.obligations.iter().filter(|o| o.outcome.is_none()).collect();
        let (obligations, obligations_hidden) =
            cap_last(obligations, |o| o.kind != ObligationKind::Objection, opts.max_obligations);
        if !obligations.is_empty() || !obligations_hidden.is_empty() {
            let mut s = String::from("Open obligations:");
            if let Some(hidden) = elision(obligations_hidden.iter().map(|o| o.id.as_str()), "open") {
                s.push('\n');
                s.push_str(&hidden);
            }
            for o in obligations {
                let mut l = format!("- {} ({}) {}", o.id, obligation_kind(o.kind), o.text);
                if !blank(&o.reference) {
                    l.push_str(&format!(" [{}]", o.reference));
                }
                s.push('\n');
                s.push_str(&line(&l, max));
            }
            sections.push(s);
        }

        if !self.claims.is_empty() {
            let (claims, claims_hidden) =
                cap_last(self.claims.iter().collect(), |c| c.status != ClaimStatus::Open, opts.max_claims);
            let mut s = String::from("Claims:");
            if let Some(hidden) = elision(claims_hidden.iter().map(|c| c.id.as_str()), "settled") {
                s.push('\n');
                s.push_str(&hidden);
            }
            for c in claims {
                let mut l = format!("- {} [{}] {}", c.id, claim_status(c.status), c.text);
                if !c.evidence.is_empty() {
                    l.push_str(&format!(" (evidence: {})", self.evidence_labels(&c.evidence)));
                }
                if !c.branches_from.is_empty() {
                    l.push_str(&format!(" (from: {})", c.branches_from.join(", ")));
                }
                if !c.challenges.is_empty() {
                    l.push_str(&format!(" (challenges: {})", c.challenges.join(", ")));
                }
                s.push('\n');
                s.push_str(&line(&l, max));
            }
            sections.push(s);
        }

        if opts.max_decisions > 0 && !self.decisions.is_empty() {
            let skip = self.decisions.len().saturating_sub(opts.max_decisions);
            let mut s = String::from("Decisions:");
            if let Some(hidden) = elision(self.decisions.iter().take(skip).map(|d| d.id.as_str()), "") {
                s.push('\n');
                s.push_str(&hidden);
            }
            for d in self.decisions.iter().skip(skip) {
                s.push('\n');
                s.push_str(&line(&format!("- {}: {} — {}", d.id, d.text, d.reason), max));
            }
            sections.push(s);
        }

        if opts.max_dead_ends > 0 && !self.dead_ends.is_empty() {
            let skip = self.dead_ends.len().saturating_sub(opts.max_dead_ends);
            let mut s = String::from("Dead ends:");
            if let Some(hidden) = elision(self.dead_ends.iter().take(skip).map(|d| d.id.as_str()), "") {
                s.push('\n');
                s.push_str(&hidden);
            }
            for d in self.dead_ends.iter().skip(skip) {
                let mut l = match d.surface.as_deref().filter(|surf| !blank(surf)) {
                    Some(surf) => format!("- {} [{surf}]: {} — {}", d.id, d.what, d.why),
                    None => format!("- {}: {} — {}", d.id, d.what, d.why),
                };
                if let Some(gap) = d.remaining_gap.as_deref().filter(|g| !blank(g)) {
                    l.push_str(&format!(" (gap: {gap})"));
                }
                s.push('\n');
                s.push_str(&line(&l, max));
            }
            sections.push(s);
        }

        let approvals: Vec<&Approval> = self.approvals.iter().filter(|a| a.used_for.is_none()).collect();
        if !approvals.is_empty() {
            let mut s = String::from("Approvals:");
            for a in approvals {
                s.push_str(&format!("\n- {} [{}]: {}", a.id, a.scope, a.text));
            }
            sections.push(s);
        }

        let questions: Vec<&Question> = self.questions.iter().filter(|q| q.answer.is_none()).collect();
        if !questions.is_empty() {
            let mut s = String::from("Unanswered questions:");
            for q in questions {
                let l = format!("- {}{} {}", q.id, if q.blocking { " (blocking)" } else { "" }, q.text);
                s.push('\n');
                s.push_str(&line(&l, max));
            }
            sections.push(s);
        }

        sections.join("\n\n")
    }

    pub fn render_markdown(&self) -> String {
        let mut o =
            String::from("<!-- generated from the mission journal; edits here are ignored -->\n\n# Mission ledger\n");
        o.push_str(&format!("\nEntries folded: {}\n", self.entries));

        o.push_str("\n## Goal\n\n");
        match &self.goal {
            Some(g) => o.push_str(&format!("{g}\n")),
            None => o.push_str("(not set)\n"),
        }

        o.push_str("\n## Goal status\n\n");
        match &self.goal_met {
            None => o.push_str("(no goal set)\n"),
            Some(gm) if gm.reopened() => o.push_str(&format!(
                "open (not yet concluded; reopened at entry {} when a finish was not accepted)\n",
                gm.n
            )),
            Some(gm) if gm.status == GoalMetStatus::Open => o.push_str("open (not yet concluded)\n"),
            Some(gm) => {
                o.push_str(goal_met_label(gm.status));
                if !blank(&gm.note) {
                    o.push_str(&format!(" — {}", md_inline(&gm.note)));
                }
                if !gm.evidence.is_empty() {
                    o.push_str(&format!(" (evidence: {})", gm.evidence.join(", ")));
                }
                o.push_str(&format!(" (entry {})\n", gm.n));
            }
        }
        if let Some(r) = &self.release {
            o.push_str(&format!(
                "\nreleased by the operator (goal not established): {} (entry {})\n",
                md_inline(&r.reason),
                r.n
            ));
        }

        o.push_str("\n## Constraints\n\n");
        if self.constraints.is_empty() {
            o.push_str("(none)\n");
        }
        for c in &self.constraints {
            match &c.retired {
                None => o.push_str(&format!("- **{}**: {}\n", c.id, md_inline(&c.text))),
                Some(r) => o.push_str(&format!("- **{}** (retired: {}): {}\n", c.id, md_inline(r), md_inline(&c.text))),
            }
        }

        o.push_str("\n## Plan\n\n");
        if self.plan.is_empty() {
            o.push_str("(none)\n");
        }
        for p in &self.plan {
            let mark = match p.status {
                StepStatus::Done => "[x]",
                StepStatus::Doing => "[>]",
                StepStatus::Todo => "[ ]",
                StepStatus::Dropped => "[-]",
            };
            o.push_str(&format!("- {mark} **{}** {}", p.id, md_inline(&p.text)));
            if p.status == StepStatus::Dropped {
                o.push_str(" (dropped)");
            }
            if !blank(&p.note) {
                o.push_str(&format!(" — {}", md_inline(&p.note)));
            }
            if !p.evidence.is_empty() {
                o.push_str(&format!(" (evidence: {})", p.evidence.join(", ")));
            }
            o.push('\n');
        }

        o.push_str("\n## Decisions\n\n");
        if self.decisions.is_empty() {
            o.push_str("(none)\n");
        }
        for d in &self.decisions {
            o.push_str(&format!("- **{}** (entry {}): {} — {}\n", d.id, d.n, md_inline(&d.text), md_inline(&d.reason)));
        }

        o.push_str("\n## Dead ends\n\n");
        if self.dead_ends.is_empty() {
            o.push_str("(none)\n");
        }
        for d in &self.dead_ends {
            o.push_str(&format!("- **{}** (entry {}): {} — {}\n", d.id, d.n, md_inline(&d.what), md_inline(&d.why)));
            if let Some(surf) = d.surface.as_deref().filter(|s| !blank(s)) {
                o.push_str(&format!("  - surface: {}\n", md_inline(surf)));
            }
            if let Some(parent) = d.parent_claim.as_deref().filter(|s| !blank(s)) {
                o.push_str(&format!("  - parent claim: {}\n", md_inline(parent)));
            }
            if let Some(failed) = d.failed_assumption.as_deref().filter(|s| !blank(s)) {
                o.push_str(&format!("  - failed assumption: {}\n", md_inline(failed)));
            }
            if let Some(gap) = d.remaining_gap.as_deref().filter(|s| !blank(s)) {
                o.push_str(&format!("  - remaining gap: {}\n", md_inline(gap)));
            }
        }

        o.push_str("\n## Reflections\n\n");
        if self.reflections.is_empty() {
            o.push_str("(none)\n");
        }
        for r in &self.reflections {
            o.push_str(&format!("- **{}** (entry {}): ruled out — {}\n", r.id, r.n, md_inline(&r.ruled_out)));
            o.push_str(&format!("  - next route: {}\n", md_inline(&r.next_route)));
            o.push_str(&format!("  - would change the conclusion: {}\n", md_inline(&r.would_change)));
        }

        o.push_str("\n## Claims\n\n");
        if self.claims.is_empty() {
            o.push_str("(none)\n");
        }
        for c in &self.claims {
            o.push_str(&format!("- **{}** [{}] {}", c.id, claim_status(c.status), md_inline(&c.text)));
            if !blank(&c.note) {
                o.push_str(&format!(" — {}", md_inline(&c.note)));
            }
            if !c.evidence.is_empty() {
                o.push_str(&format!(" (evidence: {})", c.evidence.join(", ")));
            }
            if !c.branches_from.is_empty() {
                o.push_str(&format!(" (from: {})", md_inline(&c.branches_from.join(", "))));
            }
            if !c.challenges.is_empty() {
                o.push_str(&format!(" (challenges: {})", md_inline(&c.challenges.join(", "))));
            }
            o.push('\n');
        }

        o.push_str("\n## Evidence\n");
        if self.evidence.is_empty() {
            o.push_str("\n(none)\n");
        }
        for e in &self.evidence {
            let i = &e.input;
            o.push_str(&format!(
                "\n### {} (entry {})\n\n- claim: {}\n- {} the claim; kind: {}; grade: {}; attested: {}\n- source: {}session {}, call {}\n",
                e.id,
                e.n,
                i.claim,
                if i.supports { "supports" } else { "undermines" },
                match i.kind {
                    EvidenceKind::Execution => "execution",
                    EvidenceKind::Static => "static",
                },
                i.grade_or_kind().as_str(),
                if i.attested { "yes" } else { "no" },
                match i.tool.as_deref().filter(|t| !t.is_empty()) {
                    Some(t) => format!("{t}, "),
                    None => String::new(),
                },
                i.session,
                i.call_id,
            ));
            if let Some(b) = &i.blob {
                o.push_str(&format!("- handle: {b}\n"));
            }
            if let Some((a, b)) = i.lines {
                o.push_str(&format!("- lines: {a}-{b}\n"));
            }
            o.push_str(&format!("- note: {}\n", md_inline(&i.note)));
            if let Some(q) = &i.quote {
                let fence = fence_for(q);
                o.push_str(&format!("\n{fence}\n{q}\n{fence}\n"));
            }
        }

        o.push_str("\n## Obligations\n\n");
        if self.obligations.is_empty() {
            o.push_str("(none)\n");
        }
        for ob in &self.obligations {
            o.push_str(&format!("- **{}** ({}) {}", ob.id, obligation_kind(ob.kind), md_inline(&ob.text)));
            if !blank(&ob.reference) {
                o.push_str(&format!(" [{}]", md_inline(&ob.reference)));
            }
            match &ob.outcome {
                Some(r) => o.push_str(&format!(" — settled: {}", md_inline(r))),
                None => o.push_str(" — OPEN"),
            }
            o.push('\n');
        }

        o.push_str("\n## Approvals\n\n");
        if self.approvals.is_empty() {
            o.push_str("(none)\n");
        }
        for a in &self.approvals {
            o.push_str(&format!("- **{}** [{}]: {}", a.id, md_inline(&a.scope), md_inline(&a.text)));
            match &a.used_for {
                Some(u) => o.push_str(&format!(" — used for: {}", md_inline(u))),
                None => o.push_str(" — unused"),
            }
            o.push('\n');
        }

        o.push_str("\n## Questions\n\n");
        if self.questions.is_empty() {
            o.push_str("(none)\n");
        }
        for q in &self.questions {
            o.push_str(&format!(
                "- **{}**{}: {}",
                q.id,
                if q.blocking { " (blocking)" } else { "" },
                md_inline(&q.text)
            ));
            match &q.answer {
                Some(a) => o.push_str(&format!(" — answer: {}", md_inline(a))),
                None => o.push_str(" — UNANSWERED"),
            }
            o.push('\n');
        }

        o.push_str("\n## Network scope\n\n");
        o.push_str(&authorized_hosts_line(&self.granted_hosts()));
        o.push('\n');
        for g in &self.scope_grants {
            o.push_str(&format!("- **{}** (entry {}): {}", g.id, g.n, md_inline(&g.hosts.join(", "))));
            if let Some(note) = g.note.as_deref().filter(|n| !blank(n)) {
                o.push_str(&format!(" — {}", md_inline(note)));
            }
            o.push('\n');
        }

        for r in &self.scope_revokes {
            o.push_str(&format!(
                "- **{}** (entry {}): revoked {} — {}\n",
                r.id,
                r.n,
                md_inline(&r.host),
                md_inline(&r.reason)
            ));
        }

        o.push_str("\n## Finish claims\n\n");
        if self.finishes.is_empty() {
            o.push_str("(none)\n");
        }
        for f in &self.finishes {
            let verdict = match f.accepted {
                None => "no verdict yet",
                Some(true) => "accepted",
                Some(false) => "rejected",
            };
            o.push_str(&format!("- **{}** [{}] {}", f.id, verdict, md_inline(&f.summary)));
            if !f.evidence.is_empty() {
                o.push_str(&format!(" (evidence: {})", f.evidence.join(", ")));
            }
            o.push('\n');
            for obj in &f.objections {
                o.push_str(&format!("  - objection: {}\n", md_inline(obj)));
            }
        }
        if self.security != crate::security_state::SecurityState::default() {
            render_security_section(&self.security, &mut o);
        }
        o
    }

    /// One line describing an op, for the session log's `ledger` event (`summary`).
    pub fn summarize(op: &LedgerOp) -> String {
        let s = match op {
            LedgerOp::Security(_) => "security state updated (use security_query for typed records)".to_string(),
            LedgerOp::GoalSet { text } => format!("goal set: {text}"),
            LedgerOp::ConstraintAdd { text } => format!("constraint added: {text}"),
            LedgerOp::ConstraintRetire { id, reason } => format!("constraint {id} retired: {reason}"),
            LedgerOp::PlanSet { steps } => format!("plan set ({} steps): {}", steps.len(), steps.join("; ")),
            LedgerOp::PlanAdd { text } => format!("plan step added: {text}"),
            LedgerOp::PlanUpdate { id, status, note, .. } => {
                format!("plan step {id} -> {}{}", step_status(*status), suffix(note))
            }
            LedgerOp::Reflection { next_route, .. } => format!("reflection: {next_route}"),
            LedgerOp::Decision { text, reason } => format!("decision: {text} — {reason}"),
            LedgerOp::DeadEnd { what, why, .. } => format!("dead end: {what} — {why}"),
            LedgerOp::ClaimAdd { text, .. } => format!("claim added: {text}"),
            LedgerOp::ClaimUpdate { id, status, note } => {
                format!("claim {id} -> {}{}", claim_status(*status), suffix(note))
            }
            LedgerOp::EvidenceAdd(i) => format!(
                "evidence for {} ({}, {}) from call {}: {}",
                i.claim,
                if i.supports { "supports" } else { "undermines" },
                i.source_label(),
                i.call_id,
                i.note
            ),
            LedgerOp::ObligationOpen { kind, text, .. } => {
                format!("obligation opened ({}): {text}", obligation_kind(*kind))
            }
            LedgerOp::ObligationSettle { id, outcome } => format!("obligation {id} settled: {outcome}"),
            LedgerOp::ApprovalGrant { text, scope } => format!("approval granted [{scope}]: {text}"),
            LedgerOp::ApprovalUse { id, used_for } => format!("approval {id} used for: {used_for}"),
            LedgerOp::QuestionAsk { text, blocking } => {
                format!("question asked{}: {text}", if *blocking { " (blocking)" } else { "" })
            }
            LedgerOp::QuestionAnswer { id, answer } => format!("question {id} answered: {answer}"),
            LedgerOp::FinishClaim { summary, .. } => format!("finish claimed: {summary}"),
            LedgerOp::FinishVerdict { claim, accepted, .. } => {
                format!("finish {claim} {}", if *accepted { "accepted" } else { "rejected" })
            }
            LedgerOp::GoalMetSet { status, note, .. } => format!("goal {}{}", goal_met_label(*status), suffix(note)),
            LedgerOp::GoalReopen { finish } => format!("goal open again: finish {finish} was not accepted"),
            LedgerOp::OperatorRelease { reason } => {
                format!("released by the operator (goal not established): {reason}")
            }
            LedgerOp::ScopeGrant { hosts, note } => {
                format!("scope granted: {}{}", hosts.join(", "), suffix(note.as_deref().unwrap_or("")))
            }
            LedgerOp::ScopeRevoke { host, reason } => format!("scope revoked: {host}{}", suffix(reason)),
        };
        line(&s, 200)
    }
}

fn suffix(note: &str) -> String {
    if blank(note) {
        String::new()
    } else {
        format!(": {note}")
    }
}

fn step_status(s: StepStatus) -> &'static str {
    match s {
        StepStatus::Todo => "todo",
        StepStatus::Doing => "doing",
        StepStatus::Done => "done",
        StepStatus::Dropped => "dropped",
    }
}

fn claim_status(s: ClaimStatus) -> &'static str {
    match s {
        ClaimStatus::Open => "open",
        ClaimStatus::Supported => "supported",
        ClaimStatus::Refuted => "refuted",
        ClaimStatus::Withdrawn => "withdrawn",
    }
}

/// The single line that shows the agent its network scope.
fn authorized_hosts_line(hosts: &[String]) -> String {
    if hosts.is_empty() {
        "authorized hosts: none granted".to_string()
    } else {
        format!("authorized hosts: {}", hosts.join(", "))
    }
}

fn goal_met_label(s: GoalMetStatus) -> &'static str {
    match s {
        GoalMetStatus::Open => "open",
        GoalMetStatus::Supported => "met",
        GoalMetStatus::Refuted => "cannot be met as stated",
    }
}

fn obligation_kind(k: ObligationKind) -> &'static str {
    match k {
        ObligationKind::Job => "job",
        ObligationKind::Child => "child",
        ObligationKind::Question => "question",
        ObligationKind::UnverifiedEdit => "unverified_edit",
        ObligationKind::Promise => "promise",
        ObligationKind::Objection => "objection",
    }
}

/// Human-readable summary of security observations followed by the full JSON in a collapsible
/// `<details>` block so readers see the mission goal and narrative first while keeping the complete
/// structured state accessible in the rendered Markdown.
fn render_security_section(sec: &crate::security_state::SecurityState, o: &mut String) {
    use crate::security_state::{CoverageDisposition, FindingStatus, SurfaceOutcome};

    o.push_str("\n## Security observations\n\n");

    if !sec.findings.is_empty() {
        let mut active: Vec<&crate::security_state::Finding> =
            sec.findings.values().filter(|f| f.status == FindingStatus::Active).collect();
        active.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(&b.id)));
        let withdrawn = sec.findings.len().saturating_sub(active.len());
        if withdrawn > 0 {
            o.push_str(&format!("- findings: {} active ({withdrawn} withdrawn)\n", active.len()));
        } else {
            o.push_str(&format!("- findings: {} active\n", active.len()));
        }
        for f in active {
            let cvss = f.cvss.map(|c| format!(" · CVSS {}", c.format_one_decimal())).unwrap_or_default();
            o.push_str(&format!(
                "  - **{}** [{} · {}{cvss}] {} ({})\n",
                f.id,
                f.severity.as_str(),
                f.confidence.as_str(),
                md_inline(&f.title),
                md_inline(&f.target),
            ));
        }
    }

    if !sec.assets.is_empty() {
        let mut tested = 0usize;
        let mut deferred = 0usize;
        let mut untested = 0usize;
        for a in sec.assets.values() {
            match a.coverage {
                CoverageDisposition::Tested { .. } => tested += 1,
                CoverageDisposition::Deferred { .. } => deferred += 1,
                CoverageDisposition::Untested => untested += 1,
            }
        }
        o.push_str(&format!(
            "- assets: {} ({tested} tested, {deferred} deferred, {untested} untested)\n",
            sec.assets.len()
        ));
    }

    if !sec.surface_coverage.is_empty() {
        let mut counts = [0usize; 5];
        for row in sec.surface_coverage.values() {
            let idx = match row.outcome {
                SurfaceOutcome::Reported => 0,
                SurfaceOutcome::NoIssueFound => 1,
                SurfaceOutcome::RuledOut => 2,
                SurfaceOutcome::NotApplicable => 3,
                SurfaceOutcome::NeedsFollowUp => 4,
            };
            counts[idx] += 1;
        }
        o.push_str(&format!(
            "- surface coverage: {} ({} reported, {} no issue found, {} ruled out, {} not applicable, {} needs follow-up)\n",
            sec.surface_coverage.len(),
            counts[0],
            counts[1],
            counts[2],
            counts[3],
            counts[4],
        ));
    }

    let extras = [
        ("credentials", sec.credentials.len()),
        ("footholds", sec.footholds.len()),
        ("unlocked conditions", sec.unlocked.len()),
        ("crashes", sec.crashes.len()),
        ("facts", sec.facts.len()),
        ("relations", sec.relations.len()),
        ("blocked routes", sec.blocked.len()),
    ];
    let nonzero: Vec<String> = extras.iter().filter(|(_, n)| *n > 0).map(|(k, n)| format!("{n} {k}")).collect();
    if !nonzero.is_empty() {
        o.push_str(&format!("- other: {}\n", nonzero.join(", ")));
    }

    if let Ok(json) = serde_json::to_string_pretty(sec) {
        let fence = fence_for(&json);
        o.push_str("\n<details>\n<summary>Raw security state (JSON)</summary>\n\n");
        o.push_str(&fence);
        o.push_str("json\n");
        o.push_str(&json);
        o.push('\n');
        o.push_str(&fence);
        o.push_str("\n\n</details>\n");
    }
}

/// Free text on one Markdown list line: line breaks would end the list item.
fn md_inline(s: &str) -> String {
    s.replace("\r\n", " ⏎ ").replace(['\n', '\r'], " ⏎ ")
}

/// A code fence longer than any backtick run in `text`.
fn fence_for(text: &str) -> String {
    let mut longest = 0usize;
    let mut run = 0usize;
    for ch in text.chars() {
        if ch == '`' {
            run = run.saturating_add(1);
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat(longest.saturating_add(1).max(3))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: u64, op: LedgerOp) -> Entry {
        Entry { n, ts_ms: 1000 + n, session: SessionId::from("s-test"), from_user: false, op, mac: String::new() }
    }

    fn build(ops: Vec<LedgerOp>) -> LedgerState {
        let entries: Vec<Entry> = ops.into_iter().enumerate().map(|(i, op)| entry(i as u64 + 1, op)).collect();
        LedgerState::fold(&entries)
    }

    fn ev(claim: &str, supports: bool, attested: bool) -> EvidenceInput {
        EvidenceInput {
            claim: claim.into(),
            kind: EvidenceKind::Execution,
            supports,
            session: SessionId::from("s-x"),
            call_id: CallId::from("call-1"),
            blob: Some(BlobId::from("ab12")),
            lines: Some((2, 4)),
            quote: Some("hello ``` world".into()),
            note: "ran it".into(),
            attested,
            tool: None,
            grade: None,
        }
    }

    fn refusal(state: &LedgerState, op: LedgerOp, from_user: bool) -> String {
        match state.validate(&op, from_user) {
            Err(m) => m,
            Ok(()) => panic!("expected refusal for {op:?}"),
        }
    }

    fn all_ops() -> Vec<LedgerOp> {
        vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ConstraintAdd { text: "never touch prod".into() },
            LedgerOp::ConstraintRetire { id: "k1".into(), reason: "lifted".into() },
            LedgerOp::PlanSet { steps: vec!["a".into(), "b".into()] },
            LedgerOp::PlanAdd { text: "c".into() },
            LedgerOp::PlanUpdate {
                id: "p1".into(),
                status: StepStatus::Done,
                note: "n".into(),
                evidence: vec!["e1".into()],
            },
            LedgerOp::Reflection {
                ruled_out: "try A, try B".into(),
                next_route: "instrument C".into(),
                would_change: "a clean run of the target".into(),
            },
            LedgerOp::Decision { text: "t".into(), reason: "r".into() },
            LedgerOp::DeadEnd {
                what: "w".into(),
                why: "y".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            },
            LedgerOp::ClaimAdd {
                text: "it works".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ClaimUpdate { id: "c1".into(), status: ClaimStatus::Supported, note: String::new() },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            LedgerOp::ObligationOpen { kind: ObligationKind::Job, text: "job".into(), reference: "pid 4".into() },
            LedgerOp::ObligationSettle { id: "o1".into(), outcome: "done".into() },
            LedgerOp::ApprovalGrant { text: "ok to push".into(), scope: "git push".into() },
            LedgerOp::ApprovalUse { id: "a1".into(), used_for: "pushed".into() },
            LedgerOp::QuestionAsk { text: "which?".into(), blocking: true },
            LedgerOp::QuestionAnswer { id: "q1".into(), answer: "this".into() },
            LedgerOp::FinishClaim { summary: "done".into(), evidence: vec!["e1".into()] },
            LedgerOp::FinishVerdict {
                claim: "f1".into(),
                accepted: false,
                objections: vec!["no".into()],
                verifier: Some(SessionId::from("s-v")),
            },
            LedgerOp::GoalMetSet {
                status: GoalMetStatus::Supported,
                note: "ran it".into(),
                evidence: vec!["e1".into()],
            },
            LedgerOp::GoalReopen { finish: "f1".into() },
            LedgerOp::OperatorRelease { reason: "good enough".into() },
            LedgerOp::ScopeGrant {
                hosts: vec!["a.example".into(), "b.example".into()],
                note: Some("for the crawl".into()),
            },
            LedgerOp::ScopeRevoke { host: "b.example".into(), reason: "out of scope".into() },
        ]
    }

    #[test]
    fn ids_are_assigned_by_position() {
        let s = build(vec![
            LedgerOp::ConstraintAdd { text: "a".into() },
            LedgerOp::ConstraintAdd { text: "b".into() },
            LedgerOp::PlanSet { steps: vec!["one".into(), "two".into()] },
            LedgerOp::PlanAdd { text: "three".into() },
            LedgerOp::Decision { text: "d".into(), reason: "r".into() },
            LedgerOp::DeadEnd {
                what: "w".into(),
                why: "y".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            LedgerOp::ObligationOpen { kind: ObligationKind::Promise, text: "o".into(), reference: String::new() },
            LedgerOp::ApprovalGrant { text: "a".into(), scope: "s".into() },
            LedgerOp::QuestionAsk { text: "q".into(), blocking: false },
            LedgerOp::FinishClaim { summary: "f".into(), evidence: vec![] },
        ]);
        assert_eq!(s.constraints.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["k1", "k2"]);
        assert_eq!(s.plan.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["p1", "p2", "p3"]);
        assert_eq!(s.decisions[0].id, "d1");
        assert_eq!(s.decisions[0].n, 5);
        assert_eq!(s.dead_ends[0].id, "x1");
        assert_eq!(s.claims[0].id, "c1");
        assert_eq!(s.evidence[0].id, "e1");
        assert_eq!(s.claims[0].evidence, ["e1"]);
        assert_eq!(s.obligations[0].id, "o1");
        assert_eq!(s.approvals[0].id, "a1");
        assert_eq!(s.questions[0].id, "q1");
        assert_eq!(s.finishes[0].id, "f1");
        assert_eq!(s.entries, 12);
    }

    #[test]
    fn plan_set_replaces_and_numbering_continues() {
        let s = build(vec![
            LedgerOp::PlanSet { steps: vec!["a".into(), "b".into(), "c".into()] },
            LedgerOp::PlanUpdate {
                id: "p1".into(),
                status: StepStatus::Done,
                note: "checked".into(),
                evidence: vec![],
            },
            LedgerOp::PlanUpdate {
                id: "p3".into(),
                status: StepStatus::Dropped,
                note: "not needed".into(),
                evidence: vec![],
            },
            LedgerOp::PlanSet { steps: vec!["d".into(), "e".into()] },
        ]);
        let st: Vec<(&str, StepStatus)> = s.plan.iter().map(|p| (p.id.as_str(), p.status)).collect();
        assert_eq!(
            st,
            [
                ("p1", StepStatus::Done),
                ("p2", StepStatus::Dropped),
                ("p3", StepStatus::Dropped),
                ("p4", StepStatus::Todo),
                ("p5", StepStatus::Todo)
            ]
        );
        assert_eq!(s.plan[0].note, "checked");
        assert_eq!(s.plan[1].note, "replaced by a new plan");
        assert_eq!(s.plan[2].note, "not needed");
    }

    #[test]
    fn effects_of_updates() {
        let s = build(vec![
            LedgerOp::ConstraintAdd { text: "a".into() },
            LedgerOp::ConstraintRetire { id: "k1".into(), reason: "lifted".into() },
            LedgerOp::PlanAdd { text: "x".into() },
            LedgerOp::PlanUpdate {
                id: "p1".into(),
                status: StepStatus::Doing,
                note: String::new(),
                evidence: vec!["e1".into()],
            },
            LedgerOp::PlanUpdate {
                id: "p1".into(),
                status: StepStatus::Done,
                note: "ok".into(),
                evidence: vec!["e2".into()],
            },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ClaimUpdate { id: "c1".into(), status: ClaimStatus::Withdrawn, note: "wrong".into() },
            LedgerOp::ObligationOpen { kind: ObligationKind::Job, text: "o".into(), reference: String::new() },
            LedgerOp::ObligationSettle { id: "o1".into(), outcome: "finished".into() },
            LedgerOp::ApprovalGrant { text: "a".into(), scope: "s".into() },
            LedgerOp::ApprovalUse { id: "a1".into(), used_for: "push".into() },
            LedgerOp::QuestionAsk { text: "q".into(), blocking: true },
            LedgerOp::QuestionAnswer { id: "q1".into(), answer: "yes".into() },
            LedgerOp::FinishClaim { summary: "f".into(), evidence: vec![] },
            LedgerOp::FinishVerdict {
                claim: "f1".into(),
                accepted: true,
                objections: vec!["minor".into()],
                verifier: None,
            },
        ]);
        assert_eq!(s.constraints[0].retired.as_deref(), Some("lifted"));
        assert_eq!(s.plan[0].status, StepStatus::Done);
        assert_eq!(s.plan[0].note, "ok");
        assert_eq!(s.plan[0].evidence, ["e1", "e2"]);
        assert_eq!(s.claims[0].status, ClaimStatus::Withdrawn);
        assert_eq!(s.claims[0].note, "wrong");
        assert_eq!(s.obligations[0].outcome.as_deref(), Some("finished"));
        assert_eq!(s.approvals[0].used_for.as_deref(), Some("push"));
        assert_eq!(s.questions[0].answer.as_deref(), Some("yes"));
        assert_eq!(s.finishes[0].accepted, Some(true));
        assert_eq!(s.finishes[0].objections, ["minor"]);
    }

    #[test]
    fn apply_ignores_unknown_ids() {
        let base = build(vec![
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::PlanAdd { text: "p".into() },
        ]);
        let mut s = base.clone();
        let ops = vec![
            LedgerOp::ConstraintRetire { id: "k9".into(), reason: "r".into() },
            LedgerOp::PlanUpdate { id: "p9".into(), status: StepStatus::Done, note: "n".into(), evidence: vec![] },
            LedgerOp::ClaimUpdate { id: "c9".into(), status: ClaimStatus::Refuted, note: "n".into() },
            LedgerOp::EvidenceAdd(ev("c9", true, true)),
            LedgerOp::ObligationSettle { id: "o9".into(), outcome: "x".into() },
            LedgerOp::ApprovalUse { id: "a9".into(), used_for: "x".into() },
            LedgerOp::QuestionAnswer { id: "q9".into(), answer: "x".into() },
            LedgerOp::FinishVerdict { claim: "f9".into(), accepted: true, objections: vec![], verifier: None },
        ];
        for (i, op) in ops.into_iter().enumerate() {
            s.apply(&entry(10 + i as u64, op));
        }
        assert_eq!(s.claims, base.claims);
        assert_eq!(s.plan, base.plan);
        assert!(s.evidence.is_empty());
        assert_eq!(s.entries, 10);
    }

    #[test]
    fn fold_equals_repeated_apply() {
        let entries: Vec<Entry> = all_ops().into_iter().enumerate().map(|(i, op)| entry(i as u64 + 1, op)).collect();
        let mut s = LedgerState::default();
        for e in &entries {
            s.apply(e);
        }
        assert_eq!(s, LedgerState::fold(&entries));
        assert_eq!(s.entries, entries.len() as u64);
    }

    #[test]
    fn user_only_ops_are_refused_from_a_tool_call() {
        let s = build(vec![
            LedgerOp::ConstraintAdd { text: "a".into() },
            LedgerOp::QuestionAsk { text: "q".into(), blocking: true },
        ]);
        let ops = vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ConstraintAdd { text: "c".into() },
            LedgerOp::ConstraintRetire { id: "k1".into(), reason: "r".into() },
            LedgerOp::ApprovalGrant { text: "t".into(), scope: "s".into() },
            LedgerOp::QuestionAnswer { id: "q1".into(), answer: "a".into() },
        ];
        for op in ops {
            let m = refusal(&s, op.clone(), false);
            assert!(m.contains("operator's own words") && m.contains("cannot be written by a tool call"), "{m}");
            assert!(s.validate(&op, true).is_ok(), "{op:?}");
        }
    }

    #[test]
    fn unknown_ids_are_refused_with_the_known_ones_listed() {
        let s = build(vec![
            LedgerOp::ConstraintAdd { text: "a".into() },
            LedgerOp::PlanSet { steps: vec!["a".into(), "b".into()] },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ObligationOpen { kind: ObligationKind::Job, text: "o".into(), reference: String::new() },
            LedgerOp::ApprovalGrant { text: "a".into(), scope: "s".into() },
            LedgerOp::QuestionAsk { text: "q".into(), blocking: false },
            LedgerOp::FinishClaim { summary: "f".into(), evidence: vec![] },
        ]);
        let m = refusal(
            &s,
            LedgerOp::PlanUpdate { id: "p7".into(), status: StepStatus::Doing, note: String::new(), evidence: vec![] },
            false,
        );
        assert!(m.contains("`p7`") && m.contains("p1, p2"), "{m}");
        let m = refusal(
            &s,
            LedgerOp::ClaimUpdate { id: "c5".into(), status: ClaimStatus::Open, note: String::new() },
            false,
        );
        assert!(m.contains("`c5`") && m.contains("c1"), "{m}");
        let m = refusal(&s, LedgerOp::EvidenceAdd(ev("c5", true, true)), false);
        assert!(m.contains("c1"), "{m}");
        let m = refusal(&s, LedgerOp::ObligationSettle { id: "o5".into(), outcome: "x".into() }, false);
        assert!(m.contains("o1"), "{m}");
        let m = refusal(&s, LedgerOp::ApprovalUse { id: "a5".into(), used_for: "x".into() }, false);
        assert!(m.contains("a1"), "{m}");
        let m = refusal(&s, LedgerOp::QuestionAnswer { id: "q5".into(), answer: "x".into() }, true);
        assert!(m.contains("q1"), "{m}");
        let m = refusal(&s, LedgerOp::ConstraintRetire { id: "k5".into(), reason: "x".into() }, true);
        assert!(m.contains("k1"), "{m}");
        let m = refusal(
            &s,
            LedgerOp::FinishVerdict { claim: "f5".into(), accepted: true, objections: vec![], verifier: None },
            false,
        );
        assert!(m.contains("f1"), "{m}");
        let m = refusal(
            &s,
            LedgerOp::PlanUpdate {
                id: "p1".into(),
                status: StepStatus::Done,
                note: String::new(),
                evidence: vec!["e4".into()],
            },
            false,
        );
        assert!(m.contains("`e4`") && m.contains("`evidence` tool"), "{m}");
        let empty = LedgerState::default();
        let m = refusal(
            &empty,
            LedgerOp::PlanUpdate { id: "p1".into(), status: StepStatus::Doing, note: String::new(), evidence: vec![] },
            false,
        );
        assert!(m.contains("no plan step has been recorded"), "{m}");
    }

    #[test]
    fn empty_text_is_refused() {
        let s = LedgerState::default();
        let ops = vec![
            LedgerOp::PlanSet { steps: vec![] },
            LedgerOp::PlanSet { steps: vec!["ok".into(), "  \n".into()] },
            LedgerOp::PlanAdd { text: " ".into() },
            LedgerOp::Decision { text: "".into(), reason: "r".into() },
            LedgerOp::DeadEnd {
                what: "\t".into(),
                why: "y".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            },
            LedgerOp::ClaimAdd {
                text: "".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ObligationOpen { kind: ObligationKind::Job, text: " ".into(), reference: String::new() },
            LedgerOp::QuestionAsk { text: "".into(), blocking: false },
            LedgerOp::FinishClaim { summary: "  ".into(), evidence: vec![] },
        ];
        for op in ops {
            refusal(&s, op, false);
        }
        refusal(&s, LedgerOp::GoalSet { text: " ".into() }, true);
        refusal(&s, LedgerOp::ConstraintAdd { text: "".into() }, true);
        // The sentence names the parameter of the `note` tool that was empty, not the field of the record.
        let m = refusal(
            &s,
            LedgerOp::DeadEnd {
                what: "\t".into(),
                why: "y".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            },
            false,
        );
        assert!(m.starts_with("The `text` of the dead end is empty."), "{m}");
        let m = refusal(
            &s,
            LedgerOp::DeadEnd {
                what: "w".into(),
                why: "".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            },
            false,
        );
        assert!(m.starts_with("The `why` of the dead end is empty."), "{m}");
        let m = refusal(&s, LedgerOp::Decision { text: "t".into(), reason: " ".into() }, false);
        assert!(m.starts_with("The `why` of the decision is empty."), "{m}");
        assert!(s.validate(&LedgerOp::PlanSet { steps: vec!["x".into()] }, false).is_ok());
    }

    #[test]
    fn plan_update_rules() {
        let s = build(vec![
            LedgerOp::PlanAdd { text: "a".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
        ]);
        let upd = |status, note: &str, evidence: Vec<&str>| LedgerOp::PlanUpdate {
            id: "p1".into(),
            status,
            note: note.into(),
            evidence: evidence.into_iter().map(String::from).collect(),
        };
        let m = refusal(&s, upd(StepStatus::Done, "  ", vec![]), false);
        assert!(m.contains("p1") && m.contains("note") && m.contains("evidence"), "{m}");
        assert!(s.validate(&upd(StepStatus::Done, "ran the tests", vec![]), false).is_ok());
        assert!(s.validate(&upd(StepStatus::Done, "", vec!["e1"]), false).is_ok());
        refusal(&s, upd(StepStatus::Done, "", vec!["e2"]), false);
        refusal(&s, upd(StepStatus::Dropped, "", vec![]), false);
        assert!(s.validate(&upd(StepStatus::Dropped, "obsolete", vec![]), false).is_ok());
        assert!(s.validate(&upd(StepStatus::Doing, "", vec![]), false).is_ok());
    }

    #[test]
    fn claim_update_rules() {
        let mut ops = vec![LedgerOp::ClaimAdd {
            text: "c".into(),
            assets: Vec::new(),
            branches_from: Vec::new(),
            challenges: Vec::new(),
        }];
        let upd = |status, note: &str| LedgerOp::ClaimUpdate { id: "c1".into(), status, note: note.into() };
        let s = build(ops.clone());
        let m = refusal(&s, upd(ClaimStatus::Supported, ""), false);
        assert!(m.contains("`evidence`") && m.contains("attested"), "{m}");
        ops.push(LedgerOp::EvidenceAdd(ev("c1", true, false)));
        refusal(&build(ops.clone()), upd(ClaimStatus::Supported, "n"), false);
        ops.push(LedgerOp::EvidenceAdd(ev("c1", false, true)));
        refusal(&build(ops.clone()), upd(ClaimStatus::Supported, "n"), false);
        ops.push(LedgerOp::EvidenceAdd(ev("c1", true, true)));
        let s = build(ops);
        assert!(s.validate(&upd(ClaimStatus::Supported, ""), false).is_ok());
        refusal(&s, upd(ClaimStatus::Refuted, " "), false);
        refusal(&s, upd(ClaimStatus::Withdrawn, ""), false);
        assert!(s.validate(&upd(ClaimStatus::Refuted, "it fails"), false).is_ok());
        assert!(s.validate(&upd(ClaimStatus::Open, ""), false).is_ok());
    }

    #[test]
    fn evidence_add_rules() {
        let s = build(vec![LedgerOp::ClaimAdd {
            text: "c".into(),
            assets: Vec::new(),
            branches_from: Vec::new(),
            challenges: Vec::new(),
        }]);
        assert!(s.validate(&LedgerOp::EvidenceAdd(ev("c1", true, true)), false).is_ok());
        let mut no_note = ev("c1", true, true);
        no_note.note = "  ".into();
        refusal(&s, LedgerOp::EvidenceAdd(no_note), false);
    }

    #[test]
    fn settle_and_use_twice_are_refused() {
        let s = build(vec![
            LedgerOp::ObligationOpen { kind: ObligationKind::Child, text: "o".into(), reference: String::new() },
            LedgerOp::ApprovalGrant { text: "a".into(), scope: "s".into() },
        ]);
        let settle = LedgerOp::ObligationSettle { id: "o1".into(), outcome: "done".into() };
        let used = LedgerOp::ApprovalUse { id: "a1".into(), used_for: "x".into() };
        assert!(s.validate(&settle, false).is_ok());
        assert!(s.validate(&used, false).is_ok());
        let mut s2 = s.clone();
        s2.apply(&entry(3, settle.clone()));
        s2.apply(&entry(4, used.clone()));
        assert!(refusal(&s2, settle, false).contains("already settled"));
        assert!(refusal(&s2, used, false).contains("already used"));
        refusal(&s, LedgerOp::ObligationSettle { id: "o1".into(), outcome: " ".into() }, false);
    }

    #[test]
    fn constraint_retire_twice_is_refused() {
        let s = build(vec![
            LedgerOp::ConstraintAdd { text: "a".into() },
            LedgerOp::ConstraintRetire { id: "k1".into(), reason: "r".into() },
        ]);
        assert!(refusal(&s, LedgerOp::ConstraintRetire { id: "k1".into(), reason: "again".into() }, true)
            .contains("already retired"));
    }

    #[test]
    fn finish_claim_is_refused_while_items_are_open() {
        let long = "x".repeat(200);
        let s = build(vec![
            LedgerOp::PlanSet { steps: vec![long.clone(), "second".into()] },
            LedgerOp::PlanUpdate { id: "p2".into(), status: StepStatus::Done, note: "ok".into(), evidence: vec![] },
            LedgerOp::ObligationOpen {
                kind: ObligationKind::Job,
                text: "benchmark job".into(),
                reference: String::new(),
            },
            LedgerOp::ClaimAdd {
                text: "it is fast".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::QuestionAsk { text: "blocking q".into(), blocking: true },
            LedgerOp::QuestionAsk { text: "idle q".into(), blocking: false },
        ]);
        let m = refusal(&s, LedgerOp::FinishClaim { summary: "done".into(), evidence: vec![] }, false);
        assert!(m.contains(&format!("- p1 {}", "x".repeat(80))) && !m.contains(&"x".repeat(81)), "{m}");
        assert!(!m.contains("p2 second"), "{m}");
        assert!(
            m.contains("- o1 benchmark job") && m.contains("- c1 it is fast") && m.contains("- q1 blocking q"),
            "{m}"
        );
        assert!(!m.contains("q2"), "{m}");
        for tool in ["`plan`", "wait for the job or agent", "`claim`", "ask_user"] {
            assert!(m.contains(tool), "{tool} missing: {m}");
        }
        let clean = build(vec![
            LedgerOp::PlanAdd { text: "a".into() },
            LedgerOp::PlanUpdate { id: "p1".into(), status: StepStatus::Dropped, note: "n".into(), evidence: vec![] },
            LedgerOp::QuestionAsk { text: "idle".into(), blocking: false },
        ]);
        assert!(clean.validate(&LedgerOp::FinishClaim { summary: "done".into(), evidence: vec![] }, false).is_ok());
        refusal(&clean, LedgerOp::FinishClaim { summary: "done".into(), evidence: vec!["e1".into()] }, false);
    }

    #[test]
    fn finish_verdict_rules() {
        let s = build(vec![LedgerOp::FinishClaim { summary: "f".into(), evidence: vec![] }]);
        let v = |claim: &str| LedgerOp::FinishVerdict {
            claim: claim.into(),
            accepted: true,
            objections: vec![],
            verifier: None,
        };
        assert!(s.validate(&v("f1"), false).is_ok());
        assert!(s.validate(&v("f1"), true).is_ok());
        refusal(&s, v("f2"), false);
        let mut s2 = s.clone();
        s2.apply(&entry(2, v("f1")));
        assert!(refusal(&s2, v("f1"), false).contains("already has a verdict"));
    }

    #[test]
    fn open_items_lists_each_kind() {
        let s = build(vec![
            LedgerOp::PlanSet { steps: vec!["a".into(), "b".into(), "c".into(), "d".into()] },
            LedgerOp::PlanUpdate { id: "p2".into(), status: StepStatus::Doing, note: String::new(), evidence: vec![] },
            LedgerOp::PlanUpdate { id: "p3".into(), status: StepStatus::Done, note: "n".into(), evidence: vec![] },
            LedgerOp::PlanUpdate { id: "p4".into(), status: StepStatus::Dropped, note: "n".into(), evidence: vec![] },
            LedgerOp::ObligationOpen { kind: ObligationKind::Job, text: "a".into(), reference: String::new() },
            LedgerOp::ObligationOpen { kind: ObligationKind::Job, text: "b".into(), reference: String::new() },
            LedgerOp::ObligationSettle { id: "o1".into(), outcome: "x".into() },
            LedgerOp::ClaimAdd {
                text: "a".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ClaimAdd {
                text: "b".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ClaimUpdate { id: "c2".into(), status: ClaimStatus::Withdrawn, note: "n".into() },
            LedgerOp::QuestionAsk { text: "a".into(), blocking: true },
            LedgerOp::QuestionAsk { text: "b".into(), blocking: true },
            LedgerOp::QuestionAsk { text: "c".into(), blocking: false },
            LedgerOp::QuestionAnswer { id: "q2".into(), answer: "x".into() },
        ]);
        let o = s.open_items();
        assert_eq!(o.plan, ["p1", "p2"]);
        assert_eq!(o.obligations, ["o2"]);
        assert_eq!(o.claims, ["c1"]);
        assert_eq!(o.questions, ["q1"]);
        assert!(!o.is_empty());
        assert!(LedgerState::default().open_items().is_empty());
    }

    #[test]
    fn an_objection_obligation_is_open_until_settled_and_is_labelled() {
        let s = build(vec![LedgerOp::ObligationOpen {
            kind: ObligationKind::Objection,
            text: "no test ran".into(),
            reference: "f1".into(),
        }]);
        assert_eq!(s.open_items().obligations, ["o1"]);
        assert_eq!(
            LedgerState::summarize(&LedgerOp::ObligationOpen {
                kind: ObligationKind::Objection,
                text: "no test ran".into(),
                reference: String::new(),
            }),
            "obligation opened (objection): no test ran"
        );
        assert_eq!(serde_json::to_string(&ObligationKind::Objection).unwrap_or_default(), "\"objection\"");
        assert!(s.brief(&BriefOpts::default()).contains("(objection) no test ran"));
    }

    fn rich_state() -> LedgerState {
        build(vec![
            LedgerOp::GoalSet { text: "Ship the parser\nwith tests".into() },
            LedgerOp::ConstraintAdd { text: "never touch prod".into() },
            LedgerOp::ConstraintAdd { text: "old rule".into() },
            LedgerOp::ConstraintRetire { id: "k2".into(), reason: "lifted".into() },
            LedgerOp::PlanSet { steps: vec!["read".into(), "write".into(), "test".into(), "scrapped".into()] },
            LedgerOp::PlanUpdate {
                id: "p1".into(),
                status: StepStatus::Done,
                note: "read it".into(),
                evidence: vec![],
            },
            LedgerOp::PlanUpdate { id: "p2".into(), status: StepStatus::Doing, note: String::new(), evidence: vec![] },
            LedgerOp::PlanUpdate { id: "p4".into(), status: StepStatus::Dropped, note: "no".into(), evidence: vec![] },
            LedgerOp::ObligationOpen {
                kind: ObligationKind::Job,
                text: "bench running".into(),
                reference: "pid 7".into(),
            },
            LedgerOp::ObligationOpen {
                kind: ObligationKind::Promise,
                text: "settled one".into(),
                reference: String::new(),
            },
            LedgerOp::ObligationSettle { id: "o2".into(), outcome: "kept".into() },
            LedgerOp::ClaimAdd {
                text: "parser handles nesting".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            LedgerOp::Decision { text: "use nom".into(), reason: "speed".into() },
            LedgerOp::Decision { text: "drop serde".into(), reason: "size".into() },
            LedgerOp::Decision { text: "pin rust".into(), reason: "ci".into() },
            LedgerOp::DeadEnd {
                what: "regex parser".into(),
                why: "no recursion".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            },
            LedgerOp::DeadEnd {
                what: "peg".into(),
                why: "slow".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            },
            LedgerOp::Reflection {
                ruled_out: "regex and peg parsers".into(),
                next_route: "instrument the recursive descent path".into(),
                would_change: "a clean run of the target".into(),
            },
            LedgerOp::ApprovalGrant { text: "ok to push".into(), scope: "git push".into() },
            LedgerOp::ApprovalGrant { text: "ok to delete".into(), scope: "rm".into() },
            LedgerOp::ApprovalUse { id: "a2".into(), used_for: "cleanup".into() },
            LedgerOp::QuestionAsk { text: "which dialect?".into(), blocking: true },
            LedgerOp::QuestionAsk { text: "answered one".into(), blocking: false },
            LedgerOp::QuestionAnswer { id: "q2".into(), answer: "x".into() },
        ])
    }

    #[test]
    fn brief_order_omission_and_content() {
        let b = rich_state().brief(&BriefOpts::default());
        let order = [
            "Goal: Ship the parser\nwith tests",
            "Constraints:\n- k1: never touch prod",
            "Plan:\n[x] p1 read — read it\n[>] p2 write\n[ ] p3 test",
            "Open obligations:\n- o1 (job) bench running [pid 7]",
            "Claims:\n- c1 [open] parser handles nesting (evidence: e1 run)",
            "Decisions:",
            "Dead ends:",
            "Approvals:\n- a1 [git push]: ok to push",
            "Unanswered questions:\n- q1 (blocking) which dialect?",
        ];
        let mut at = 0;
        for part in order {
            let found = b[at..].find(part);
            assert!(found.is_some(), "{part:?} missing or out of order in:\n{b}");
            at += found.unwrap_or(0) + part.len();
        }
        for absent in ["old rule", "scrapped", "settled one", "ok to delete", "answered one", "hello", "ran it"] {
            assert!(!b.contains(absent), "{absent} should be omitted:\n{b}");
        }
        assert_eq!(b, rich_state().brief(&BriefOpts::default()));
        assert_eq!(LedgerState::default().brief(&BriefOpts::default()), "");
        let only_goal = build(vec![LedgerOp::GoalSet { text: "g".into() }]).brief(&BriefOpts::default());
        assert_eq!(only_goal, "Goal: g\n\nGoal status: open (not yet concluded)\nauthorized hosts: none granted");
    }

    #[test]
    fn brief_limits_and_cuts() {
        let s = rich_state();
        let b = s.brief(&BriefOpts { max_decisions: 2, max_dead_ends: 1, max_line: 400, ..BriefOpts::default() });
        assert!(!b.contains("d1:") && b.contains("d2: drop serde — size") && b.contains("d3: pin rust — ci"), "{b}");
        assert!(!b.contains("x1:") && b.contains("x2: peg — slow"), "{b}");
        let long = "y".repeat(100);
        let s = build(vec![
            LedgerOp::GoalSet { text: long.clone() },
            LedgerOp::ConstraintAdd { text: long.clone() },
            LedgerOp::PlanAdd { text: long.clone() },
            LedgerOp::ClaimAdd {
                text: "é".repeat(100),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
        ]);
        let b = s.brief(&BriefOpts { max_decisions: 1, max_dead_ends: 1, max_line: 20, ..BriefOpts::default() });
        // the operator's words are never cut
        assert!(b.contains(&format!("Goal: {long}")) && b.contains(&format!("k1: {long}")), "{b}");
        let plan_line = b.lines().find(|l| l.starts_with("[ ] p1")).unwrap_or("");
        assert_eq!(plan_line.chars().count(), 20);
        assert!(plan_line.ends_with('…'));
        let claim_line = b.lines().find(|l| l.starts_with("- c1")).unwrap_or("");
        assert_eq!(claim_line.chars().count(), 20);
        assert!(claim_line.ends_with('…'));
        // a cap of 0 lists none of the capped items, and says how many it left out
        let s = capped_state(3, 1, 3, 2);
        let zero = BriefOpts { max_plan_done: 0, max_claims: 0, max_obligations: 0, ..BriefOpts::default() };
        let b = s.brief(&zero);
        assert!(!b.contains("[x]") && !b.contains("c1 [") && !b.contains("c2 [") && !b.contains("- o1"), "{b}");
        assert!(
            b.contains("(3 older done not shown: p1–p3;") && b.contains("(2 older settled not shown: c1–c2;"),
            "{b}"
        );
        assert!(b.contains("(3 older open not shown: o1–o3;"), "{b}");
    }

    /// A ledger with `done` done plan steps, `todo` todo ones, `settled` withdrawn claims followed by `open`
    /// open ones, and `obl` open obligations.
    fn capped_state(done: usize, todo: usize, obl: usize, settled: usize) -> LedgerState {
        let mut ops = Vec::new();
        for i in 0..done + todo {
            ops.push(LedgerOp::PlanAdd { text: format!("step {i}") });
        }
        for i in 0..done {
            ops.push(LedgerOp::PlanUpdate {
                id: format!("p{}", i + 1),
                status: StepStatus::Done,
                note: String::new(),
                evidence: vec![],
            });
        }
        for i in 0..obl {
            ops.push(LedgerOp::ObligationOpen {
                kind: ObligationKind::Job,
                text: format!("job {i}"),
                reference: String::new(),
            });
        }
        for i in 0..settled {
            ops.push(LedgerOp::ClaimAdd {
                text: format!("settled claim {i}"),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            });
            ops.push(LedgerOp::ClaimUpdate {
                id: format!("c{}", i + 1),
                status: ClaimStatus::Withdrawn,
                note: "no".into(),
            });
        }
        ops.push(LedgerOp::ClaimAdd {
            text: "still open".into(),
            assets: Vec::new(),
            branches_from: Vec::new(),
            challenges: Vec::new(),
        });
        build(ops)
    }

    fn plan_ids(b: &str, mark: &str) -> Vec<String> {
        b.lines()
            .filter_map(|l| l.strip_prefix(mark))
            .filter_map(|l| l.split_whitespace().next().map(str::to_string))
            .collect()
    }

    #[test]
    fn brief_caps_done_plan_steps_at_below_and_above_the_bound() {
        let s = capped_state(7, 2, 0, 0);
        let b = s.brief(&BriefOpts { max_plan_done: 3, ..BriefOpts::default() });
        assert_eq!(plan_ids(&b, "[x]"), ["p5", "p6", "p7"], "{b}");
        assert_eq!(plan_ids(&b, "[ ]"), ["p8", "p9"], "todo steps are always listed: {b}");
        assert!(b.contains("Plan:\n(4 older done not shown: p1–p4; call `ledger` to read them)\n[x] p5"), "{b}");
        // exactly at the bound and above it nothing is left out
        for cap in [7, 8, usize::MAX] {
            let b = s.brief(&BriefOpts { max_plan_done: cap, ..BriefOpts::default() });
            assert_eq!(plan_ids(&b, "[x]").len(), 7, "{b}");
            assert!(!b.contains("not shown"), "{b}");
        }
        // one below the bound leaves one out
        let b = s.brief(&BriefOpts { max_plan_done: 6, ..BriefOpts::default() });
        assert!(b.contains("(1 older done not shown: p1;"), "{b}");
    }

    #[test]
    fn brief_caps_open_obligations_at_below_and_above_the_bound() {
        let s = capped_state(0, 0, 6, 0);
        let b = s.brief(&BriefOpts { max_obligations: 4, ..BriefOpts::default() });
        assert!(
            b.contains("Open obligations:\n(2 older open not shown: o1–o2; call `ledger` to read them)\n- o3"),
            "{b}"
        );
        assert!(b.contains("- o6") && !b.contains("- o2 "), "{b}");
        for cap in [6, 7, usize::MAX] {
            let b = s.brief(&BriefOpts { max_obligations: cap, ..BriefOpts::default() });
            assert!(b.contains("- o1 ") && !b.contains("not shown"), "{b}");
        }
        let b = s.brief(&BriefOpts { max_obligations: 5, ..BriefOpts::default() });
        assert!(b.contains("(1 older open not shown: o1;"), "{b}");
    }

    #[test]
    fn brief_caps_settled_claims_but_never_open_ones() {
        // c1..c5 settled, c6 open
        let s = capped_state(0, 0, 0, 5);
        let b = s.brief(&BriefOpts { max_claims: 2, ..BriefOpts::default() });
        assert!(
            b.contains("Claims:\n(3 older settled not shown: c1–c3; call `ledger` to read them)\n- c4 [withdrawn]"),
            "{b}"
        );
        assert!(b.contains("- c5 [withdrawn]") && b.contains("- c6 [open] still open"), "{b}");
        for cap in [5, 6, usize::MAX] {
            let b = s.brief(&BriefOpts { max_claims: cap, ..BriefOpts::default() });
            assert!(b.contains("- c1 [withdrawn]") && !b.contains("not shown"), "{b}");
        }
        let b = s.brief(&BriefOpts { max_claims: 4, ..BriefOpts::default() });
        assert!(b.contains("(1 older settled not shown: c1;"), "{b}");
        // an open claim older than the settled ones is kept at cap 0
        let s = build(vec![
            LedgerOp::ClaimAdd {
                text: "first, open".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ClaimAdd {
                text: "second".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::ClaimUpdate { id: "c2".into(), status: ClaimStatus::Withdrawn, note: "no".into() },
        ]);
        let b = s.brief(&BriefOpts { max_claims: 0, ..BriefOpts::default() });
        assert!(b.contains("- c1 [open] first, open") && !b.contains("- c2 ") && b.contains("(1 older settled"), "{b}");
    }

    #[test]
    fn brief_open_plan_steps_are_never_left_out() {
        // p1 todo, p2 done, p3 doing, p4 done, p5 done: the todo and doing steps stay at cap 0
        let s = build(vec![
            LedgerOp::PlanSet { steps: (1..=5).map(|i| format!("s{i}")).collect() },
            LedgerOp::PlanUpdate { id: "p2".into(), status: StepStatus::Done, note: String::new(), evidence: vec![] },
            LedgerOp::PlanUpdate { id: "p3".into(), status: StepStatus::Doing, note: String::new(), evidence: vec![] },
            LedgerOp::PlanUpdate { id: "p4".into(), status: StepStatus::Done, note: String::new(), evidence: vec![] },
            LedgerOp::PlanUpdate { id: "p5".into(), status: StepStatus::Done, note: String::new(), evidence: vec![] },
        ]);
        let b = s.brief(&BriefOpts { max_plan_done: 1, ..BriefOpts::default() });
        // non-contiguous hidden ids come out as runs
        assert!(b.contains("(2 older done not shown: p2, p4;"), "{b}");
        assert!(b.contains("[ ] p1 s1") && b.contains("[>] p3 s3") && b.contains("[x] p5 s5"), "{b}");
        let b = s.brief(&BriefOpts { max_plan_done: 0, ..BriefOpts::default() });
        assert!(b.contains("(3 older done not shown: p2, p4–p5;"), "{b}");
        assert!(b.contains("[ ] p1 s1") && b.contains("[>] p3 s3") && !b.contains("[x]"), "{b}");
    }

    #[test]
    fn elision_ids_are_joined_as_runs() {
        let say = |ids: &[&str]| elision(ids.iter().copied(), "done");
        assert_eq!(say(&[]), None);
        let line =
            say(&["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10", "p11", "p13"]).unwrap_or_default();
        assert_eq!(line, "(12 older done not shown: p1–p11, p13; call `ledger` to read them)");
        assert_eq!(id_runs(["p1", "c2", "c3", "p4", "x"].into_iter()), "p1, c2–c3, p4, x");
        assert_eq!(
            elision(["d1", "d2"].into_iter(), "").as_deref(),
            Some("(2 older not shown: d1–d2; call `ledger` to read them)")
        );
    }

    #[test]
    fn long_mission_brief_is_much_smaller_with_the_caps() {
        // 65 done and 5 todo steps, 74 claims (60 settled, 14 open), 25 open obligations, lines near 200 chars
        let text = |what: &str, i: usize| format!("{what} {i} {}", "x".repeat(200 - what.len() - 8));
        let mut ops = vec![LedgerOp::GoalSet { text: "audit the target".into() }];
        for i in 0..70 {
            ops.push(LedgerOp::PlanAdd { text: text("step", i) });
        }
        for i in 0..65 {
            ops.push(LedgerOp::PlanUpdate {
                id: format!("p{}", i + 1),
                status: StepStatus::Done,
                note: String::new(),
                evidence: vec![],
            });
        }
        for i in 0..25 {
            ops.push(LedgerOp::ObligationOpen {
                kind: ObligationKind::Job,
                text: text("job", i),
                reference: String::new(),
            });
        }
        for i in 0..74 {
            ops.push(LedgerOp::ClaimAdd {
                text: text("claim", i),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            });
            if i < 60 {
                ops.push(LedgerOp::ClaimUpdate {
                    id: format!("c{}", i + 1),
                    status: ClaimStatus::Withdrawn,
                    note: "no".into(),
                });
            }
        }
        let s = build(ops);
        let uncapped = s.brief(&BriefOpts {
            max_plan_done: usize::MAX,
            max_claims: usize::MAX,
            max_obligations: usize::MAX,
            ..BriefOpts::default()
        });
        let capped = s.brief(&BriefOpts::default());
        let (u, c) = (uncapped.chars().count(), capped.chars().count());
        println!("brief of a long mission: {u} characters uncapped, {c} capped");
        assert!(c * 2 < u, "uncapped {u}, capped {c}");
        assert!(capped.contains("(60 older done not shown: p1–p60;"), "{capped}");
        assert!(capped.contains("(50 older settled not shown: c1–c50;"), "{capped}");
        assert!(capped.contains("(5 older open not shown: o1–o5;"), "{capped}");
        // every open claim and every todo step is still listed
        assert_eq!(capped.matches("[open]").count(), 14, "{capped}");
        assert_eq!(plan_ids(&capped, "[ ]").len(), 5, "{capped}");
    }

    #[test]
    fn brief_says_when_older_items_are_hidden() {
        let s = rich_state();
        let b = s.brief(&BriefOpts { max_decisions: 2, max_dead_ends: 1, max_line: 400, ..BriefOpts::default() });
        assert!(b.contains("(1 older not shown: d1; call `ledger` to read them)"), "{b}");
        assert!(b.contains("(1 older not shown: x1; call `ledger` to read them)"), "{b}");
        let b = s.brief(&BriefOpts { max_decisions: 1, max_dead_ends: 2, max_line: 400, ..BriefOpts::default() });
        assert!(b.contains("(2 older not shown: d1–d2; call `ledger` to read them)"), "{b}");
        let b = s.brief(&BriefOpts::default());
        assert!(!b.contains("not shown"), "{b}");
    }

    #[test]
    fn elision_line_names_at_most_six_runs() {
        let ids: Vec<String> = (1..=300).step_by(2).map(|i| format!("p{i}")).collect();
        let line = elision(ids.iter().map(String::as_str), "done").unwrap_or_default();
        assert_eq!(line, "(150 older done not shown: p1, p3, p5, …, p295, p297, p299; call `ledger` to read them)");
        // six runs are named in full, seven are cut
        let six = ["p1", "p3", "p5", "p7", "p9", "p11"];
        assert_eq!(id_runs(six.into_iter()), "p1, p3, p5, p7, p9, p11");
        let seven = ["p1", "p3", "p5", "p7", "p9", "p11", "p13"];
        assert_eq!(id_runs(seven.into_iter()), "p1, p3, p5, …, p9, p11, p13");
    }

    #[test]
    fn elision_line_with_interleaved_dropped_steps_stays_within_max_line() {
        let mut ops = vec![LedgerOp::PlanSet { steps: (1..=300).map(|i| format!("s{i}")).collect() }];
        for i in 1..=300 {
            let status = if i % 2 == 1 { StepStatus::Done } else { StepStatus::Dropped };
            ops.push(LedgerOp::PlanUpdate { id: format!("p{i}"), status, note: "n".into(), evidence: vec![] });
        }
        let b = build(ops).brief(&BriefOpts::default());
        let elision = b.lines().find(|l| l.contains("not shown")).unwrap_or("");
        assert!(elision.chars().count() <= BriefOpts::default().max_line, "{elision}");
        assert!(elision.contains("p1, p3, p5, …, p285, p287, p289;"), "{elision}");
    }

    fn objection_ledger() -> LedgerState {
        let mut ops = Vec::new();
        for i in 0..4 {
            ops.push(LedgerOp::ObligationOpen {
                kind: ObligationKind::Job,
                text: format!("job {i}"),
                reference: String::new(),
            });
        }
        ops.push(LedgerOp::ObligationOpen {
            kind: ObligationKind::Objection,
            text: "no test ran".into(),
            reference: String::new(),
        });
        for i in 4..6 {
            ops.push(LedgerOp::ObligationOpen {
                kind: ObligationKind::Job,
                text: format!("job {i}"),
                reference: String::new(),
            });
        }
        build(ops)
    }

    #[test]
    fn open_objections_are_never_hidden_by_the_obligation_cap() {
        let s = objection_ledger();
        for cap in [0, 1, 3] {
            let b = s.brief(&BriefOpts { max_obligations: cap, ..BriefOpts::default() });
            assert!(b.contains("(objection) no test ran"), "cap {cap}: {b}");
            assert_eq!(b.matches("(job)").count(), cap, "cap {cap}: {b}");
        }
        let b = s.brief(&BriefOpts { max_obligations: 0, ..BriefOpts::default() });
        assert!(b.contains("(6 older open not shown: o1–o4, o6–o7;"), "{b}");
        // the listed ones keep their order
        let b = s.brief(&BriefOpts { max_obligations: 1, ..BriefOpts::default() });
        let (obj, job) = (b.find("(objection)"), b.find("job 5"));
        assert!(obj.is_some() && job.is_some() && obj < job, "{b}");
    }

    #[test]
    fn uncapped_lists_everything() {
        let o = BriefOpts::uncapped();
        assert_eq!((o.max_plan_done, o.max_claims, o.max_obligations), (usize::MAX, usize::MAX, usize::MAX));
        assert_eq!(
            BriefOpts { max_plan_done: 5, max_claims: 10, max_obligations: 20, ..o.clone() },
            BriefOpts::default()
        );
        let mut ops = vec![LedgerOp::PlanSet { steps: (1..=30).map(|i| format!("s{i}")).collect() }];
        for i in 1..=30 {
            ops.push(LedgerOp::PlanUpdate {
                id: format!("p{i}"),
                status: StepStatus::Done,
                note: String::new(),
                evidence: vec![],
            });
            ops.push(LedgerOp::ClaimAdd {
                text: format!("claim {i}"),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            });
            ops.push(LedgerOp::ClaimUpdate { id: format!("c{i}"), status: ClaimStatus::Withdrawn, note: "no".into() });
            ops.push(LedgerOp::ObligationOpen {
                kind: ObligationKind::Job,
                text: format!("job {i}"),
                reference: String::new(),
            });
        }
        let s = build(ops);
        let b = s.brief(&o);
        assert!(!b.contains("not shown"), "{b}");
        assert_eq!(b.matches("[x] p").count(), 30, "{b}");
        assert_eq!(b.matches("[withdrawn]").count(), 30, "{b}");
        assert_eq!(b.matches("(job)").count(), 30, "{b}");
        assert!(s.brief(&BriefOpts::default()).contains("not shown"));
    }

    #[test]
    fn markdown_contains_every_record() {
        let md = rich_state().render_markdown();
        assert!(md.starts_with("<!-- generated from the mission journal; edits here are ignored -->\n"));
        for needle in [
            "Ship the parser",
            "never touch prod",
            "old rule",
            "lifted",
            "read it",
            "scrapped",
            "bench running",
            "pid 7",
            "settled one",
            "kept",
            "parser handles nesting",
            "use nom",
            "speed",
            "regex parser",
            "no recursion",
            "## Reflections",
            "instrument the recursive descent path",
            "would change the conclusion",
            "ok to push",
            "ok to delete",
            "cleanup",
            "which dialect?",
            "answered one",
            "### e1",
            "handle: ab12",
            "lines: 2-4",
            "call call-1",
            "session s-x",
            "ran it",
        ] {
            assert!(md.contains(needle), "{needle} missing:\n{md}");
        }
        // The quote contains a triple backtick, so its fence must be longer.
        assert!(md.contains("````\nhello ``` world\n````"), "{md}");
        assert_eq!(md, rich_state().render_markdown());
    }

    #[test]
    fn summarize_is_one_short_line() {
        for op in all_ops() {
            let s = LedgerState::summarize(&op);
            assert!(!s.is_empty() && !s.contains('\n') && s.chars().count() <= 200, "{s}");
        }
        let long = LedgerOp::GoalSet { text: "z\n".repeat(500) };
        let s = LedgerState::summarize(&long);
        assert_eq!(s.chars().count(), 200);
        assert!(s.contains("goal set"));
    }

    #[test]
    fn every_op_round_trips_through_serde() {
        for op in all_ops() {
            let json = serde_json::to_string(&op).unwrap_or_default();
            let back: Result<LedgerOp, _> = serde_json::from_str(&json);
            assert_eq!(back.ok(), Some(op.clone()), "{json}");
        }
        // Defaulted fields may be absent on the wire.
        let op: Result<LedgerOp, _> = serde_json::from_str(r#"{"op":"plan_update","id":"p1","status":"done"}"#);
        assert!(
            matches!(op, Ok(LedgerOp::PlanUpdate { evidence, note, .. }) if evidence.is_empty() && note.is_empty())
        );
        let state = rich_state();
        let json = serde_json::to_string(&state).unwrap_or_default();
        assert_eq!(serde_json::from_str::<LedgerState>(&json).ok(), Some(state));
    }

    fn static_ev(claim: &str) -> EvidenceInput {
        EvidenceInput { kind: EvidenceKind::Static, ..ev(claim, true, true) }
    }

    /// A goal, an ordinary claim `c1`, and execution evidence `e1` (entry 3).
    fn with_goal_and_run() -> LedgerState {
        build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "it runs".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
        ])
    }

    fn conclude(status: GoalMetStatus, evidence: &[&str]) -> LedgerOp {
        LedgerOp::GoalMetSet {
            status,
            note: "ran the target".into(),
            evidence: evidence.iter().map(|e| e.to_string()).collect(),
        }
    }

    #[test]
    fn goal_met_is_absent_before_a_goal_and_open_after() {
        assert_eq!(LedgerState::default().goal_met, None);
        assert_eq!(
            build(vec![LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new()
            }])
            .goal_met,
            None
        );
        let s = build(vec![LedgerOp::GoalSet { text: "g".into() }]);
        assert_eq!(s.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Open));
        // Setting the goal again does not reopen a conclusion.
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            conclude(GoalMetStatus::Supported, &["e1"]),
            LedgerOp::GoalSet { text: "g2".into() },
        ]);
        assert_eq!(s.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Supported));
    }

    #[test]
    fn goal_met_needs_a_goal_and_execution_evidence() {
        // before any goal
        let s = build(vec![
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
        ]);
        for st in [GoalMetStatus::Supported, GoalMetStatus::Refuted] {
            assert!(refusal(&s, conclude(st, &["e1"]), false).contains("no goal yet"));
        }
        let s = with_goal_and_run();
        // model-authored: accepted from a tool call
        assert!(s.validate(&conclude(GoalMetStatus::Supported, &["e1"]), false).is_ok());
        assert!(s.validate(&conclude(GoalMetStatus::Refuted, &["e1"]), false).is_ok());
        let folded = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            conclude(GoalMetStatus::Refuted, &["e1"]),
        ]);
        let gm = folded.goal_met.unwrap_or_else(|| panic!("goal_met"));
        assert_eq!((gm.status, gm.evidence, gm.n), (GoalMetStatus::Refuted, vec!["e1".to_string()], 4));
        // no evidence, unknown evidence, blank note
        assert!(refusal(&s, conclude(GoalMetStatus::Supported, &[]), false).contains("needs evidence"));
        assert!(refusal(&s, conclude(GoalMetStatus::Supported, &["e9"]), false)
            .contains("Existing evidence record ids: e1"));
        let blank_note =
            LedgerOp::GoalMetSet { status: GoalMetStatus::Supported, note: " ".into(), evidence: vec!["e1".into()] };
        assert!(refusal(&s, blank_note, false).contains("note"));
        // static-only basis
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(static_ev("c1")),
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
        ]);
        for st in [GoalMetStatus::Supported, GoalMetStatus::Refuted] {
            let m = refusal(&s, conclude(st, &["e1"]), false);
            assert!(m.contains("None of the cited evidence is a run") && m.contains("Run the target"), "{m}");
        }
        // static plus execution is enough
        assert!(s.validate(&conclude(GoalMetStatus::Supported, &["e1", "e2"]), false).is_ok());
        // evidence that does not support, or is not attested, is refused
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", false, true)),
            LedgerOp::EvidenceAdd(ev("c1", true, false)),
        ]);
        assert!(refusal(&s, conclude(GoalMetStatus::Supported, &["e1"]), false)
            .contains("not attested evidence that supports"));
        assert!(refusal(&s, conclude(GoalMetStatus::Supported, &["e2"]), false)
            .contains("not attested evidence that supports"));
    }

    #[test]
    fn goal_met_cannot_be_withdrawn_or_repeated() {
        let s = with_goal_and_run();
        let m = refusal(&s, conclude(GoalMetStatus::Open, &["e1"]), false);
        assert!(m.contains("cannot be reopened or withdrawn"), "{m}");
        // No wire spelling of a withdrawn status exists.
        let w: Result<LedgerOp, _> = serde_json::from_str(r#"{"op":"goal_met_set","status":"withdrawn"}"#);
        assert!(w.is_err());
        // A forged Open entry cannot retract a conclusion.
        let mut s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            conclude(GoalMetStatus::Supported, &["e1"]),
        ]);
        s.apply(&entry(5, LedgerOp::GoalMetSet { status: GoalMetStatus::Open, note: String::new(), evidence: vec![] }));
        assert_eq!(s.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Supported));
        // The same conclusion again is refused; the other one needs execution evidence recorded after it.
        assert!(refusal(&s, conclude(GoalMetStatus::Supported, &["e1"]), false).contains("already recorded as met"));
        let m = refusal(&s, conclude(GoalMetStatus::Refuted, &["e1"]), false);
        assert!(m.contains("run the target again") && m.contains("entry 4"), "{m}");
        s.apply(&entry(5, LedgerOp::EvidenceAdd(static_ev("c1"))));
        assert!(refusal(&s, conclude(GoalMetStatus::Refuted, &["e2"]), false)
            .contains("None of the cited evidence is a run"));
        s.apply(&entry(6, LedgerOp::EvidenceAdd(ev("c1", true, true))));
        assert!(s.validate(&conclude(GoalMetStatus::Refuted, &["e3"]), false).is_ok());
        s.apply(&entry(7, conclude(GoalMetStatus::Refuted, &["e3"])));
        assert_eq!(s.goal_met.as_ref().map(|g| (g.status, g.n)), Some((GoalMetStatus::Refuted, 7)));
    }

    /// A goal concluded as `status` on `e1` (entry 4), then finished (`f1`, entry 5).
    fn concluded_and_finished(status: GoalMetStatus) -> Vec<LedgerOp> {
        vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "it runs".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            conclude(status, &["e1"]),
            LedgerOp::FinishClaim { summary: "done".into(), evidence: vec![] },
        ]
    }

    fn verdict(claim: &str, accepted: bool) -> LedgerOp {
        LedgerOp::FinishVerdict {
            claim: claim.into(),
            accepted,
            objections: if accepted { vec![] } else { vec!["no test ran".into()] },
            verifier: None,
        }
    }

    fn reopen(finish: &str) -> LedgerOp {
        LedgerOp::GoalReopen { finish: finish.into() }
    }

    #[test]
    fn only_the_rejection_of_the_latest_finish_reopens_the_goal() {
        assert_eq!(serde_json::to_string(&reopen("f1")).unwrap_or_default(), r#"{"op":"goal_reopen","finish":"f1"}"#);
        // No such finish; a finish without a verdict; an accepted one.
        let mut ops = concluded_and_finished(GoalMetStatus::Supported);
        let pending = build(ops.clone());
        assert!(refusal(&pending, reopen("f9"), false).contains("Existing finish claim ids: f1"));
        assert!(refusal(&pending, reopen("f1"), false).contains("was not rejected by a verifier"));
        ops.push(verdict("f1", true));
        let accepted = build(ops.clone());
        assert!(refusal(&accepted, reopen("f1"), false).contains("was not rejected by a verifier"));
        // Forged into the journal all the same, none of them retracts the conclusion.
        for forged in ["f1", "f9"] {
            let mut s = accepted.clone();
            s.apply(&entry(7, reopen(forged)));
            assert_eq!(s.goal_met.as_ref().map(|g| (g.status, g.n)), Some((GoalMetStatus::Supported, 4)));
            assert!(!s.finishes[0].reopened_goal);
        }

        // Both conclusions are reopened by a rejection, whoever appends the entry.
        for status in [GoalMetStatus::Supported, GoalMetStatus::Refuted] {
            let mut ops = concluded_and_finished(status);
            ops.push(verdict("f1", false));
            let rejected = build(ops.clone());
            assert!(rejected.validate(&reopen("f1"), false).is_ok());
            assert!(rejected.validate(&reopen("f1"), true).is_ok());
            ops.push(reopen("f1"));
            let s = build(ops);
            let gm = s.goal_met.clone().unwrap_or_else(|| panic!("goal_met"));
            assert_eq!((gm.status, gm.note.as_str(), gm.evidence.len(), gm.n), (GoalMetStatus::Open, "", 0, 7));
            assert!(gm.reopened() && s.finishes[0].reopened_goal);
            // The model reads an open goal; the operator's Markdown says where it was reopened.
            assert!(s.brief(&BriefOpts::default()).contains("Goal status: open (not yet concluded)"));
            assert!(s
                .render_markdown()
                .contains("open (not yet concluded; reopened at entry 7 when a finish was not accepted)"));
            assert!(refusal(&s, reopen("f1"), false).contains("already reopened the goal"));
        }
        assert!(!build(vec![LedgerOp::GoalSet { text: "g".into() }]).goal_met.is_some_and(|g| g.reopened()));
    }

    #[test]
    fn a_reopened_goal_is_concluded_only_on_runs_recorded_after_it() {
        let mut ops = concluded_and_finished(GoalMetStatus::Refuted);
        ops.extend([verdict("f1", false), reopen("f1")]);
        let mut s = build(ops);
        // Neither conclusion can rest on what was shown before the rejection.
        for status in [GoalMetStatus::Supported, GoalMetStatus::Refuted] {
            let m = refusal(&s, conclude(status, &["e1"]), false);
            assert!(
                m.contains("The goal is open again") && m.contains("entry 7") && m.contains("cite that new record")
            );
        }
        // A static record added afterwards is not a run; a new run is, for either conclusion (the same
        // one as before included).
        s.apply(&entry(8, LedgerOp::EvidenceAdd(static_ev("c1"))));
        assert!(refusal(&s, conclude(GoalMetStatus::Refuted, &["e2"]), false)
            .contains("None of the cited evidence is a run"));
        s.apply(&entry(9, LedgerOp::EvidenceAdd(ev("c1", true, true))));
        assert!(s.validate(&conclude(GoalMetStatus::Refuted, &["e3"]), false).is_ok());
        assert!(s.validate(&conclude(GoalMetStatus::Supported, &["e1", "e3"]), false).is_ok());
        s.apply(&entry(10, conclude(GoalMetStatus::Supported, &["e3"])));
        assert_eq!(s.goal_met.as_ref().map(|g| (g.status, g.n)), Some((GoalMetStatus::Supported, 10)));
        // The same rejection does not reopen the new conclusion: validated or forged.
        assert!(refusal(&s, reopen("f1"), false).contains("already reopened the goal"));
        s.apply(&entry(11, reopen("f1")));
        assert_eq!(s.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Supported));
        // Nor does an older rejection once a later finish exists; the later one, rejected, does.
        s.apply(&entry(12, LedgerOp::FinishClaim { summary: "done again".into(), evidence: vec![] }));
        s.finishes[0].reopened_goal = false;
        assert!(refusal(&s, reopen("f1"), false).contains("is not the latest finish claim"));
        s.apply(&entry(13, reopen("f1")));
        assert_eq!(s.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Supported));
        s.apply(&entry(14, verdict("f2", false)));
        assert!(s.validate(&reopen("f2"), false).is_ok());
        s.apply(&entry(15, reopen("f2")));
        assert_eq!(s.goal_met.as_ref().map(|g| (g.status, g.n)), Some((GoalMetStatus::Open, 15)));
        // Nothing to reopen while it is open, or before a goal.
        s.finishes[1].reopened_goal = false;
        assert!(refusal(&s, reopen("f2"), false).contains("no conclusion about the goal to reopen"));
        let goalless =
            build(vec![LedgerOp::FinishClaim { summary: "x".into(), evidence: vec![] }, verdict("f1", false)]);
        assert!(refusal(&goalless, reopen("f1"), false).contains("no conclusion about the goal to reopen"));
    }

    #[test]
    fn goal_met_is_not_an_ordinary_open_claim() {
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            LedgerOp::ClaimUpdate { id: "c1".into(), status: ClaimStatus::Supported, note: String::new() },
        ]);
        assert_eq!(s.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Open));
        assert!(s.open_items().claims.is_empty());
        assert!(s.open_items().is_empty());
        assert_eq!(s.claims.len(), 1);
        assert!(s.validate(&LedgerOp::FinishClaim { summary: "done".into(), evidence: vec![] }, false).is_ok());
    }

    #[test]
    fn goal_met_is_rendered_in_brief_and_markdown() {
        let open = build(vec![LedgerOp::GoalSet { text: "g".into() }]);
        assert!(open.brief(&BriefOpts::default()).contains("Goal status: open (not yet concluded)"));
        assert!(open.render_markdown().contains("## Goal status\n\nopen (not yet concluded)"));
        assert!(LedgerState::default().render_markdown().contains("(no goal set)"));
        let ops = |st| {
            vec![
                LedgerOp::GoalSet { text: "g".into() },
                LedgerOp::ClaimAdd {
                    text: "c".into(),
                    assets: Vec::new(),
                    branches_from: Vec::new(),
                    challenges: Vec::new(),
                },
                LedgerOp::EvidenceAdd(ev("c1", true, true)),
                conclude(st, &["e1"]),
            ]
        };
        let met = build(ops(GoalMetStatus::Supported));
        assert!(met.brief(&BriefOpts::default()).contains("Goal status: met — ran the target (evidence: e1 run)"));
        assert!(met.render_markdown().contains("met — ran the target (evidence: e1) (entry 4)"));
        let no = build(ops(GoalMetStatus::Refuted));
        assert!(no
            .brief(&BriefOpts::default())
            .contains("Goal status: cannot be met as stated — ran the target (evidence: e1 run)"));
        assert!(!no.brief(&BriefOpts::default()).contains("not yet concluded"));
    }

    #[test]
    fn release_is_operator_only_and_never_reads_as_success() {
        let with_goal = build(vec![LedgerOp::GoalSet { text: "g".into() }]);
        let op = LedgerOp::OperatorRelease { reason: "good enough for now".into() };
        let m = refusal(&with_goal, op.clone(), false);
        assert!(m.contains("operator's own words") && m.contains("cannot be written by a tool call"), "{m}");
        assert!(with_goal.validate(&op, true).is_ok());
        let blank_reason = LedgerOp::OperatorRelease { reason: "  ".into() };
        assert!(refusal(&with_goal, blank_reason, true).contains("reason"));
        let m = refusal(&LedgerState::default(), op.clone(), true);
        assert!(m.contains("no goal has been set"), "{m}");
        let released = build(vec![LedgerOp::GoalSet { text: "g".into() }, op.clone()]);
        assert_eq!(released.release, Some(Release { reason: "good enough for now".into(), n: 2 }));
        assert!(refusal(&released, op, true).contains("already released"));
        let b = released.brief(&BriefOpts::default());
        assert!(b.contains("released by the operator (goal not established): good enough for now"), "{b}");
        assert!(b.contains("Goal status: open (not yet concluded)"), "{b}");
        let md = released.render_markdown();
        assert!(md.contains("released by the operator (goal not established): good enough for now (entry 2)"), "{md}");
        // A release leaves the goal-met claim alone.
        assert_eq!(released.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Open));
    }

    #[test]
    fn scope_grants_are_operator_only_and_listed() {
        let s = build(vec![LedgerOp::GoalSet { text: "g".into() }]);
        let grant =
            |hosts: &[&str]| LedgerOp::ScopeGrant { hosts: hosts.iter().map(|h| h.to_string()).collect(), note: None };
        let m = refusal(&s, grant(&["a.example"]), false);
        assert!(m.contains("operator's own words") && m.contains("cannot be written by a tool call"), "{m}");
        assert!(s.validate(&grant(&["a.example", "*.b.example", "10.0.0.1:8080"]), true).is_ok());
        assert!(refusal(&s, grant(&[]), true).contains("at least one host"));
        assert!(refusal(&s, grant(&["a.example", " "]), true).contains("entry"));
        assert!(refusal(&s, grant(&[""]), true).contains("entry"));
        for bad in ["a.example,b.example", "a.example b.example", " a.example", "a.example\n"] {
            let m = refusal(&s, grant(&[bad]), true);
            assert!(m.contains("one host per entry"), "{bad:?}: {m}");
        }
        // none granted
        let b = s.brief(&BriefOpts::default());
        assert!(b.contains("authorized hosts: none granted"), "{b}");
        assert!(s.granted_hosts().is_empty());
        // grants accumulate, de-duplicated, first-seen order
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ScopeGrant { hosts: vec!["b.example".into(), "a.example".into()], note: Some("crawl".into()) },
            LedgerOp::ScopeGrant {
                hosts: vec!["A.example".into(), "c.example".into(), "b.example".into()],
                note: None,
            },
        ]);
        assert_eq!(s.granted_hosts(), ["b.example", "a.example", "c.example"]);
        assert_eq!(s.scope_grants.iter().map(|g| (g.id.as_str(), g.n)).collect::<Vec<_>>(), [("s1", 2), ("s2", 3)]);
        let b = s.brief(&BriefOpts::default());
        assert!(b.contains("authorized hosts: b.example, a.example, c.example"), "{b}");
        let md = s.render_markdown();
        assert!(md.contains("authorized hosts: b.example, a.example, c.example"), "{md}");
        assert!(md.contains("- **s1** (entry 2): b.example, a.example — crawl"), "{md}");
        assert!(md.contains("- **s2** (entry 3): A.example, c.example, b.example"), "{md}");
        assert!(build(vec![LedgerOp::GoalSet { text: "g".into() }])
            .render_markdown()
            .contains("authorized hosts: none granted"));
    }

    #[test]
    fn a_scope_revoke_is_operator_only_withdraws_the_grant_and_a_regrant_restores_it() {
        let grant =
            |hosts: &[&str]| LedgerOp::ScopeGrant { hosts: hosts.iter().map(|h| h.to_string()).collect(), note: None };
        let revoke = |host: &str, reason: &str| LedgerOp::ScopeRevoke { host: host.into(), reason: reason.into() };
        let s =
            build(vec![LedgerOp::GoalSet { text: "g".into() }, grant(&["a.example", "*.b.example", "127.0.0.1:9"])]);
        // A tool call cannot revoke.
        let m = refusal(&s, revoke("a.example", "r"), false);
        assert!(m.contains("operator's own words") && m.contains("cannot be written by a tool call"), "{m}");
        // Blank or malformed entries and a blank reason.
        assert!(refusal(&s, revoke(" ", "r"), true).contains("blank"));
        assert!(refusal(&s, revoke("a.example b.example", "r"), true).contains("whitespace"));
        assert!(refusal(&s, revoke("a.example", " "), true).contains("reason"));
        // A host that is not granted: the sentence lists what is granted.
        let m = refusal(&s, revoke("c.example", "r"), true);
        assert!(m.contains("not granted") && m.contains("granted now: a.example, *.b.example, 127.0.0.1:9"), "{m}");
        // A host a wildcard grant covers: the sentence names the grant to revoke.
        let m = refusal(&s, revoke("x.b.example", "r"), true);
        assert!(m.contains("`*.b.example` covers it") && m.contains("Revoke `*.b.example`"), "{m}");
        let m = refusal(&s, revoke("x.b.example:8080", "r"), true);
        assert!(m.contains("`*.b.example` covers it"), "{m}");
        assert!(s.validate(&revoke("A.Example", "scope"), true).is_ok(), "compared ignoring case");
        // The fold: the host leaves granted_hosts, the others stay, the record is kept.
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            grant(&["a.example", "*.b.example"]),
            revoke("A.example", "wrong target"),
        ]);
        assert_eq!(s.granted_hosts(), ["*.b.example"]);
        assert_eq!(s.scope_revokes.len(), 1);
        assert_eq!((s.scope_revokes[0].id.as_str(), s.scope_revokes[0].n), ("v1", 3));
        assert!(s.brief(&BriefOpts::default()).contains("authorized hosts: *.b.example"));
        let md = s.render_markdown();
        assert!(md.contains("- **v1** (entry 3): revoked A.example — wrong target"), "{md}");
        // Revoked twice is refused the second time.
        assert!(refusal(&s, revoke("a.example", "again"), true).contains("not granted"));
        // Granting it again, later, grants it again; an earlier revoke does not withdraw the later grant.
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            grant(&["a.example"]),
            revoke("a.example", "r"),
            grant(&["a.example", "d.example"]),
        ]);
        assert_eq!(s.granted_hosts(), ["a.example", "d.example"]);
        // Only the revoked host of a multi-host grant leaves.
        let s = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            grant(&["x.example", "y.example"]),
            revoke("x.example", "r"),
        ]);
        assert_eq!(s.granted_hosts(), ["y.example"]);
        // The wire form.
        let op: Result<LedgerOp, _> = serde_json::from_str(r#"{"op":"scope_revoke","host":"a.example","reason":"r"}"#);
        assert!(matches!(op, Ok(LedgerOp::ScopeRevoke { .. })));
        // A snapshot written before revokes existed folds with none.
        let old = r#"{"goal":"g","constraints":[],"plan":[],"decisions":[],"dead_ends":[],"claims":[],"evidence":[],"obligations":[],"approvals":[],"questions":[],"finishes":[],"entries":1}"#;
        let st: LedgerState = serde_json::from_str(old).unwrap_or_else(|e| panic!("{e}"));
        assert!(st.scope_revokes.is_empty());
    }

    #[test]
    fn a_journal_written_before_these_records_still_folds() {
        // The entries as the base version wrote them: no goal-met, release or scope-grant fields anywhere.
        let lines = [
            r#"{"n":1,"ts_ms":1,"session":"s-1","from_user":true,"op":"goal_set","text":"g","mac":""}"#,
            r#"{"n":2,"ts_ms":2,"session":"s-1","op":"claim_add","text":"c","mac":""}"#,
            r#"{"n":3,"ts_ms":3,"session":"s-1","op":"plan_add","text":"p","mac":""}"#,
        ];
        let entries: Vec<Entry> = lines.iter().filter_map(|l| serde_json::from_str(l).ok()).collect();
        assert_eq!(entries.len(), 3);
        let s = LedgerState::fold(&entries);
        assert_eq!(s.entries, 3);
        assert_eq!(s.release, None);
        assert!(s.scope_grants.is_empty());
        assert_eq!(s.granted_hosts(), Vec::<String>::new());
        // A goal opens the goal-met claim; that is the only non-empty new field.
        assert_eq!(s.goal_met.as_ref().map(|g| g.status), Some(GoalMetStatus::Open));
        let goalless = LedgerState::fold(&entries[1..]);
        assert_eq!((goalless.goal_met, goalless.release, goalless.scope_grants), (None, None, vec![]));
        // A persisted state without the new keys deserializes with the empty defaults.
        let old = r#"{"goal":"g","constraints":[],"plan":[],"decisions":[],"dead_ends":[],"claims":[],"evidence":[],"obligations":[],"approvals":[],"questions":[],"finishes":[],"entries":1}"#;
        let st: Result<LedgerState, _> = serde_json::from_str(old);
        let st = st.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((st.goal_met, st.release, st.scope_grants), (None, None, vec![]));
        // Optional fields may be absent on the wire for the new ops.
        let op: Result<LedgerOp, _> = serde_json::from_str(r#"{"op":"scope_grant","hosts":["a.example"]}"#);
        assert!(matches!(op, Ok(LedgerOp::ScopeGrant { note: None, .. })));
    }

    fn graded(claim: &str, tool: &str, grade: EvidenceGrade) -> EvidenceInput {
        EvidenceInput {
            kind: if grade == EvidenceGrade::Run { EvidenceKind::Execution } else { EvidenceKind::Static },
            tool: Some(tool.into()),
            grade: Some(grade),
            ..ev(claim, true, true)
        }
    }

    fn goal_with(evs: Vec<EvidenceInput>) -> LedgerState {
        let mut ops = vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
        ];
        ops.extend(evs.into_iter().map(LedgerOp::EvidenceAdd));
        build(ops)
    }

    fn conclude_with(ids: &[&str]) -> LedgerOp {
        LedgerOp::GoalMetSet {
            status: GoalMetStatus::Supported,
            note: "done".into(),
            evidence: ids.iter().map(|e| e.to_string()).collect(),
        }
    }

    #[test]
    fn evidence_without_tool_or_grade_keeps_its_old_bytes() {
        let old = r#"{"op":"evidence_add","claim":"c1","kind":"execution","supports":true,"session":"s-x","call_id":"call-1","blob":"ab12","lines":[2,4],"quote":"q","note":"ran it","attested":true}"#;
        let input = EvidenceInput { quote: Some("q".into()), ..ev("c1", true, true) };
        assert_eq!(serde_json::to_string(&LedgerOp::EvidenceAdd(input)).unwrap_or_default(), old);
        let back: Result<LedgerOp, _> = serde_json::from_str(old);
        match back {
            Ok(LedgerOp::EvidenceAdd(i)) => assert_eq!((i.tool, i.grade), (None, None)),
            other => panic!("{other:?}"),
        }
        let with = LedgerOp::EvidenceAdd(graded("c1", "dep_scan", EvidenceGrade::Analysis));
        let json = serde_json::to_string(&with).unwrap_or_default();
        assert!(json.contains(r#""tool":"dep_scan""#) && json.contains(r#""grade":"analysis""#), "{json}");
        assert_eq!(serde_json::from_str::<LedgerOp>(&json).ok(), Some(with));
    }

    #[test]
    fn grade_and_source_label_with_and_without_records() {
        let old = ev("c1", true, true);
        assert_eq!((old.grade_or_kind(), old.source_label()), (EvidenceGrade::Run, "run".to_string()));
        let read = static_ev("c1");
        assert_eq!((read.grade_or_kind(), read.source_label()), (EvidenceGrade::Read, "read".to_string()));
        let a = graded("c1", "dep_scan", EvidenceGrade::Analysis);
        assert_eq!(
            (a.grade_or_kind(), a.source_label()),
            (EvidenceGrade::Analysis, "analysis by dep_scan".to_string())
        );
        let toolless = EvidenceInput { tool: None, ..a };
        assert_eq!(toolless.source_label(), "analysis");
    }

    #[test]
    fn a_grade_that_contradicts_the_kind_is_refused() {
        let s = build(vec![LedgerOp::ClaimAdd {
            text: "c".into(),
            assets: Vec::new(),
            branches_from: Vec::new(),
            challenges: Vec::new(),
        }]);
        let run_but_static = EvidenceInput { kind: EvidenceKind::Static, ..graded("c1", "bash", EvidenceGrade::Run) };
        let analysis_but_exec =
            EvidenceInput { kind: EvidenceKind::Execution, ..graded("c1", "dep_scan", EvidenceGrade::Analysis) };
        for bad in [run_but_static, analysis_but_exec] {
            let m = refusal(&s, LedgerOp::EvidenceAdd(bad), false);
            assert!(m.contains("contradicts its kind") && m.contains("fault in the harness"), "{m}");
        }
        for ok in [
            graded("c1", "bash", EvidenceGrade::Run),
            graded("c1", "x", EvidenceGrade::Reference),
            static_ev("c1"),
            ev("c1", true, true),
        ] {
            assert!(s.validate(&LedgerOp::EvidenceAdd(ok), false).is_ok());
        }
    }

    #[test]
    fn goal_met_names_what_the_cited_evidence_is() {
        let s = goal_with(vec![graded("c1", "dep_scan", EvidenceGrade::Analysis)]);
        let m = refusal(&s, conclude_with(&["e1"]), false);
        assert_eq!(
            m,
            "None of the cited evidence is a run: e1 analysis by dep_scan. Analysis output (a dependency scan, a decompilation, cross-references) describes the target without running it: analysis is not a run. Run the target, record the run with `evidence`, and cite that record."
        );
        let s = goal_with(vec![graded("c1", "cve", EvidenceGrade::Reference)]);
        let m = refusal(&s, conclude_with(&["e1"]), false);
        assert!(m.contains("e1 reference by cve") && m.contains("a lookup is not a run"), "{m}");
        assert!(!m.contains("analysis is not a run"));
        let s = goal_with(vec![
            graded("c1", "dep_scan", EvidenceGrade::Analysis),
            graded("c1", "read_file", EvidenceGrade::Read),
        ]);
        let m = refusal(&s, conclude_with(&["e1", "e2"]), false);
        assert!(m.contains("e1 analysis by dep_scan, e2 read by read_file."), "{m}");
        let (a, r) = (m.find("analysis is not a run"), m.find("Reading source or a page"));
        assert!(a.is_some() && r.is_some() && a < r && m.ends_with("cite that record."), "{m}");
        let s = goal_with(vec![
            graded("c1", "dep_scan", EvidenceGrade::Analysis),
            graded("c1", "bash", EvidenceGrade::Run),
        ]);
        assert!(s.validate(&conclude_with(&["e1", "e2"]), false).is_ok());
    }

    #[test]
    fn views_carry_the_grade_and_the_tool() {
        let s =
            goal_with(vec![graded("c1", "dep_scan", EvidenceGrade::Analysis), ev("c1", true, true), static_ev("c1")]);
        let brief = s.brief(&BriefOpts::default());
        assert!(brief.contains("- c1 [open] c (evidence: e1 analysis by dep_scan, e2 run, e3 read)"), "{brief}");
        let met = build(vec![
            LedgerOp::GoalSet { text: "g".into() },
            LedgerOp::ClaimAdd {
                text: "c".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(graded("c1", "bash", EvidenceGrade::Run)),
            conclude_with(&["e1"]),
        ]);
        assert!(met.brief(&BriefOpts::default()).contains("Goal status: met — done (evidence: e1 run by bash)"));
        let md = s.render_markdown();
        assert!(
            md.contains("kind: static; grade: analysis; attested: yes\n- source: dep_scan, session s-x, call call-1"),
            "{md}"
        );
        assert!(md.contains("kind: execution; grade: run; attested: yes\n- source: session s-x, call call-1"), "{md}");
        assert_eq!(
            LedgerState::summarize(&LedgerOp::EvidenceAdd(graded("c1", "dep_scan", EvidenceGrade::Analysis))),
            "evidence for c1 (supports, analysis by dep_scan) from call call-1: ran it"
        );
        assert!(LedgerState::summarize(&LedgerOp::EvidenceAdd(ev("c1", false, true))).contains("(undermines, run)"));
    }

    #[test]
    fn security_observations_are_summarized_after_goal_with_raw_json_preserved() {
        use crate::security_state::{AssetInput, AssetKind, SecurityOp};
        let s = build(vec![
            LedgerOp::GoalSet { text: "Audit the service".into() },
            LedgerOp::ClaimAdd {
                text: "Host responds".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            LedgerOp::Security(SecurityOp::AssetUpsert {
                asset: AssetInput {
                    kind: AssetKind::Host,
                    locator: "app.example.test".into(),
                    evidence: vec!["e1".into()],
                    mandatory: true,
                    parent: None,
                },
            }),
        ]);
        let md = s.render_markdown();
        let goal_at = md.find("## Goal").expect("goal heading");
        let finish_at = md.find("## Finish claims").expect("finish heading");
        let sec_at = md.find("## Security observations").expect("security heading");
        let json_at = md.find("<details>\n<summary>Raw security state (JSON)</summary>").expect("details block");
        assert!(goal_at < finish_at && finish_at < sec_at && sec_at < json_at, "{md}");
        assert!(md.contains("- assets: 1 (0 tested, 0 deferred, 1 untested)"), "{md}");
        assert!(md.contains("\"locator\": \"app.example.test\""), "{md}");
    }

    #[test]
    fn claim_is_live_goal_met_dead_claim_exclusion_and_claim_update_active_finding_guard() {
        use crate::security_state::{
            FindingConfidence, FindingInput, FindingSeverity, FindingStatus, FindingUpdateInput, SecurityOp,
        };

        let mut s = build(vec![
            LedgerOp::GoalSet { text: "Verify auth bypass".into() },
            LedgerOp::ClaimAdd {
                text: "Endpoint allows unauth read".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(ev("c1", true, true)),
            LedgerOp::ClaimAdd {
                text: "Secondary check".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::EvidenceAdd(static_ev("c2")),
        ]);
        assert!(!s.claim_is_live("c999"));
        assert!(s.claim_is_live("c1"));
        assert!(s.claim_is_live("c2"));

        // Supported claim remains live.
        let sup = LedgerOp::ClaimUpdate { id: "c1".into(), status: ClaimStatus::Supported, note: String::new() };
        assert!(s.validate(&sup, false).is_ok());
        s.apply(&entry(6, sup));
        assert!(s.claim_is_live("c1"));

        // Link an active structured finding to c1.
        let finding = FindingInput {
            title: "Missing authentication on export".into(),
            description: "Unauthenticated GET returns full export.".into(),
            impact: "Cross-tenant data disclosure.".into(),
            target: "https://api.acme.test".into(),
            evidence: vec!["e1".into()],
            counterevidence: "Checked upstream proxy rules.".into(),
            confidence: FindingConfidence::High,
            confidence_rationale: None,
            severity_change_conditions: "None.".into(),
            cvss_breakdown: None,
            severity: Some(FindingSeverity::High),
            technical_analysis: None,
            remediation_steps: None,
            assumptions: None,
            poc_description: None,
            poc_handle: None,
            fix_effort: None,
            endpoint: Some("/v1/export".into()),
            method: Some("GET".into()),
            cve: None,
            cwe: Some("CWE-306".into()),
            code_locations: Vec::new(),
            fix_verification: None,
            http_exchanges: Vec::new(),
            asset: None,
            claim: Some("c1".into()),
        };
        let fid = finding.id();
        let rec_op = LedgerOp::Security(SecurityOp::FindingRecord { finding: Box::new(finding) });
        assert!(s.validate(&rec_op, false).is_ok());
        s.apply(&entry(7, rec_op));

        // Refuting or withdrawing c1 while active finding fid links to it is refused naming fid.
        for target_status in [ClaimStatus::Refuted, ClaimStatus::Withdrawn] {
            let err = refusal(
                &s,
                LedgerOp::ClaimUpdate { id: "c1".into(), status: target_status, note: "rechecked".into() },
                false,
            );
            assert!(err.contains(&fid) && err.contains("finding_update"), "{err}");
        }

        // Historical sealed journals that recorded ClaimUpdate after FindingRecord still fold cleanly via apply.
        let mut historical = s.clone();
        historical.apply(&entry(
            8,
            LedgerOp::ClaimUpdate { id: "c1".into(), status: ClaimStatus::Refuted, note: "legacy entry".into() },
        ));
        assert!(!historical.claim_is_live("c1"));
        assert_eq!(historical.security.findings[&fid].status, FindingStatus::Active);

        // Withdrawing the linked finding unblocks ClaimUpdate to Refuted / Withdrawn.
        let withdraw_fn = LedgerOp::Security(SecurityOp::FindingUpdate {
            update: Box::new(FindingUpdateInput {
                id: fid,
                update_reason: "middleware enforced auth in prod config".into(),
                title: None,
                description: None,
                impact: None,
                target: None,
                evidence: Vec::new(),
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
                http_exchanges: Vec::new(),
                status: Some(FindingStatus::Withdrawn),
                withdrawn_reason: Some("not reachable in prod".into()),
            }),
        });
        assert!(s.validate(&withdraw_fn, false).is_ok());
        s.apply(&entry(8, withdraw_fn));

        let refute_c1 =
            LedgerOp::ClaimUpdate { id: "c1".into(), status: ClaimStatus::Refuted, note: "disproved".into() };
        assert!(s.validate(&refute_c1, false).is_ok());
        s.apply(&entry(9, refute_c1));
        assert!(!s.claim_is_live("c1"));

        // GoalMetSet refuses execution evidence e1 because parent claim c1 is Refuted (alone or mixed with e2).
        let err_single = refusal(&s, conclude(GoalMetStatus::Supported, &["e1"]), false);
        assert!(
            err_single.contains("e1") && err_single.contains("c1") && err_single.contains("refuted or withdrawn"),
            "{err_single}"
        );
        let err_mixed = refusal(&s, conclude(GoalMetStatus::Supported, &["e1", "e2"]), false);
        assert!(err_mixed.contains("e1") && err_mixed.contains("c1"), "{err_mixed}");

        // Same for Withdrawn claim.
        let withdraw_c1 =
            LedgerOp::ClaimUpdate { id: "c1".into(), status: ClaimStatus::Withdrawn, note: "withdrawn".into() };
        assert!(s.validate(&withdraw_c1, false).is_ok());
        s.apply(&entry(10, withdraw_c1));
        assert!(!s.claim_is_live("c1"));
        assert!(refusal(&s, conclude(GoalMetStatus::Refuted, &["e1"]), false).contains("refuted or withdrawn"));

        // Fresh execution evidence on live claim c2 succeeds.
        s.apply(&entry(11, LedgerOp::EvidenceAdd(ev("c2", true, true))));
        assert!(s.validate(&conclude(GoalMetStatus::Refuted, &["e3"]), false).is_ok());
    }

    #[test]
    fn lineage_fields_are_backward_compatible_and_fold_cleanly() {
        // 1. Old sealed-journal JSON without lineage fields deserializes cleanly, and re-serializes
        //    to exact legacy bytes without emitting any new keys.
        let legacy_dead_end_json = r#"{"op":"dead_end","what":"SQLi on login","why":"parameterized"}"#;
        let de_op: LedgerOp = serde_json::from_str(legacy_dead_end_json).unwrap();
        assert_eq!(
            de_op,
            LedgerOp::DeadEnd {
                what: "SQLi on login".into(),
                why: "parameterized".into(),
                surface: None,
                parent_claim: None,
                failed_assumption: None,
                remaining_gap: None,
            }
        );
        assert_eq!(serde_json::to_string(&de_op).unwrap(), legacy_dead_end_json);

        let legacy_claim_json = r#"{"op":"claim_add","text":"Order endpoint leaks data"}"#;
        let cl_op: LedgerOp = serde_json::from_str(legacy_claim_json).unwrap();
        assert_eq!(
            cl_op,
            LedgerOp::ClaimAdd {
                text: "Order endpoint leaks data".into(),
                assets: Vec::new(),
                branches_from: Vec::new(),
                challenges: Vec::new(),
            }
        );
        assert_eq!(serde_json::to_string(&cl_op).unwrap(), legacy_claim_json);

        // Old folded DeadEnd and Claim snapshots without new fields also deserialize cleanly.
        let legacy_de: DeadEnd = serde_json::from_str(r#"{"id":"x1","what":"w","why":"y","n":1}"#).unwrap();
        assert_eq!(
            (legacy_de.surface, legacy_de.parent_claim, legacy_de.failed_assumption, legacy_de.remaining_gap),
            (None, None, None, None)
        );
        let legacy_claim: Claim =
            serde_json::from_str(r#"{"id":"c1","text":"t","status":"open","note":"","evidence":[]}"#).unwrap();
        assert!(legacy_claim.branches_from.is_empty() && legacy_claim.challenges.is_empty());

        // 2. Lineage-enriched ClaimAdd & DeadEnd round-trip, validate, fold, and render cleanly.
        let ops = vec![
            LedgerOp::ClaimAdd {
                text: "Direct order GET lacks owner check".into(),
                assets: vec!["as-orders".into()],
                branches_from: Vec::new(),
                challenges: Vec::new(),
            },
            LedgerOp::DeadEnd {
                what: "GET /v1/orders/42 as user_b".into(),
                why: "Returned 403 Forbidden".into(),
                surface: Some("https://api.acme.test/v1/orders/{id}".into()),
                parent_claim: Some("c1".into()),
                failed_assumption: Some("Assumed controller omitted tenant check".into()),
                remaining_gap: Some("Batch export endpoint may skip middleware".into()),
            },
            LedgerOp::ClaimAdd {
                text: "Batch order export bypasses owner check".into(),
                assets: vec!["as-orders".into()],
                branches_from: vec!["c1".into(), "x1".into()],
                challenges: vec!["cov-ruled-out-1".into()],
            },
        ];
        let mut state = LedgerState::default();
        for (idx, op) in ops.iter().enumerate() {
            assert!(state.validate(op, false).is_ok(), "op {idx} failed validate");
            let json = serde_json::to_string(op).unwrap();
            let round: LedgerOp = serde_json::from_str(&json).unwrap();
            assert_eq!(&round, op);
            state.apply(&entry(idx as u64 + 1, op.clone()));
        }
        let folded = build(ops);
        assert_eq!(folded, state);

        assert_eq!(folded.dead_ends.len(), 1);
        let x1 = &folded.dead_ends[0];
        assert_eq!(x1.id, "x1");
        assert_eq!(x1.surface.as_deref(), Some("https://api.acme.test/v1/orders/{id}"));
        assert_eq!(x1.parent_claim.as_deref(), Some("c1"));
        assert_eq!(x1.failed_assumption.as_deref(), Some("Assumed controller omitted tenant check"));
        assert_eq!(x1.remaining_gap.as_deref(), Some("Batch export endpoint may skip middleware"));

        assert_eq!(folded.claims.len(), 2);
        let c2 = &folded.claims[1];
        assert_eq!(c2.id, "c2");
        assert_eq!(c2.branches_from, vec!["c1", "x1"]);
        assert_eq!(c2.challenges, vec!["cov-ruled-out-1"]);

        // Brief and Markdown surface the lineage annotations.
        let brief = folded.brief(&BriefOpts::default());
        assert!(brief.contains("(from: c1, x1)"), "{brief}");
        assert!(brief.contains("(challenges: cov-ruled-out-1)"), "{brief}");
        assert!(brief.contains("[https://api.acme.test/v1/orders/{id}]"), "{brief}");
        assert!(brief.contains("(gap: Batch export endpoint may skip middleware)"), "{brief}");

        let md = folded.render_markdown();
        assert!(md.contains("surface: https://api.acme.test/v1/orders/{id}"), "{md}");
        assert!(md.contains("parent claim: c1"), "{md}");
        assert!(md.contains("failed assumption: Assumed controller omitted tenant check"), "{md}");
        assert!(md.contains("remaining gap: Batch export endpoint may skip middleware"), "{md}");
        assert!(md.contains("(from: c1, x1)"), "{md}");
        assert!(md.contains("(challenges: cov-ruled-out-1)"), "{md}");
    }
}
