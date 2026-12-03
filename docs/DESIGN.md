# ferret — design

ferret is an agent harness for long, unattended work on a locally hosted model. It was designed after
auditing an existing harness (DSH) and a research-discipline plugin (dsh-vr) and measuring their
behaviour on real session logs. This document is normative: where code and this text disagree, one of
them is a bug. Where a module's documentation is more detailed than a section here, that module
documentation is the precise specification and the section is the overview; the sections name those
modules. What earlier versions of this document described and the code does not have is listed under
*Roadmap* at the end; nothing listed there may be relied on.

## 1. What it optimises for

The deployment it is tuned for: one operator, an OpenAI-compatible server on the LAN (vLLM, 1M-token
window, automatic prefix caching, several concurrent sequences), sessions that run for hours without
anyone watching, and work where *what was actually observed* matters more than fluent prose.

That inverts the usual cloud trade-offs:

- **Tokens cost nothing; rebuilding the prefix costs latency.** A cached prefix is free, an edited one
  is re-read from the edit point. So the request prefix is append-only except at explicit, logged
  compactions, and nothing is ever trimmed "to save tokens".
- **Forking is free.** A child that starts from its parent's exact prefix gets a full cache hit, so
  delegation and voting can start with everything the parent knows.
- **The model is the weakest component, so it gets the smallest job.** The harness owns process,
  memory, bookkeeping and verification; the model fills typed slots inside narrow steps. A capable
  model is not slowed by this and a small one is carried by it.

## 2. Principles (each is enforced by a mechanism, not a prompt)

1. **The log is the record; the window is a view.** Every session is an append-only, hash-chained
   event log on disk. The context window is a pure function of that log (`weave`). It can be rebuilt
   at any time, so a restart, a crash and an eviction are the same operation.
2. **Window fullness is never an input to a model decision.** The model is told once, in the pack
   preamble, that context is managed and is never a reason to stop, defer or summarise. No gauge is
   shown. Budgets that do exist (steps, active time) are the harness's to enforce, not the model's to ration: no running count is shown, only one heads-up when a budget is nearly used, and the harness parks on exhaustion regardless.
3. **Tool output is admitted whole.** If it cannot be, the cut is explicit (which lines were omitted,
   sizes, outcome) and the full output stays addressable by a handle the model can page and search.
   Later eviction replaces old output with a stub carrying the same handle. Nothing is ever lost
   silently; "evicted" is always distinguishable from "never happened".
4. **Authorship is preserved.** Every record has an author (`user`, `model`, `tool`, `harness`, or
   another agent). Model-written text never appears under harness or user authority: text the
   harness embeds in its own blocks cannot open or close a harness tag, and an agent's words inside a
   harness-built report are fenced line by line. User messages are kept verbatim for the life of the
   session.
5. **State that must survive lives in the ledger, written at decision time.** Goal, constraints,
   plan, decisions, dead ends, claims, evidence, approvals and questions are typed records in an
   append-only sealed journal outside the workspace. Markdown is a generated view, never parsed.
6. **A claim rests on evidence the harness witnessed.** Evidence records point at a tool call in a
   session log and the id (SHA-256) of its stored output. The harness resolves the pointer when the
   record is written, accepts only observations (command output, file reads, fetched records), never a
   message from the harness, another agent's text or the model's own words played back, and checks
   quotes against the stored bytes.
7. **Stopping is an act, not a drift.** A turn that ends without tool calls goes through the stop
   gate. Work ends through `finish` (gated, and for a lead independently verified), `ask_user`,
   `report_blocker` or `wait` — each validated; a verifier ends with `verdict`. "Context" and "it has
   been a long time" are not blockers.
8. **Enforcement sits outside the agent's reach.** Harness state, keys, config and the tool set are
   outside the sandbox's writable area. Network scope is enforced by an egress proxy plus an OS
   sandbox that permits no other route, not by parsing shell text.
9. **Nothing leaves the machine unless configured.** No telemetry, no analytics, no fallback
   provider. Model requests go only to the configured endpoint, and tools reach no host at all until
   the operator chooses a network mode other than the default `deny_all`.
10. **Unattended is the default.** Every session is recovered from its log after a crash or restart
    (and the daemon can run as a launchd agent that restarts it), cancels reach every child, every
    child has a budget, tools that ignore cancellation are killed, and anything waiting on a human
    raises a notification, repeated while it waits when configured.
11. **Observation is the work.** For the work this is built for, the output of a tool call *is* the
    finding, so the harness never paraphrases, summarises or silently shortens it. What the model is
    shown is the stored text (after a lossless-by-line normalisation) inside an envelope that states
    the tool, the outcome, the size and the handle at both ends. The harness tracks which lines of
    every stored output have actually been put in front of the model (`ferret_core::observe`), lists
    executions with unseen lines in the HUD, labels a pattern scan as a text match rather than a
    reading, and refuses evidence whose quote is not in the stored text.
12. **Tool calls are replayed exactly.** Every complete call the model made is replayed with its
    arguments byte for byte, paired with exactly one result, in call order, for the life of the
    session. When the window must shrink, replayed reasoning goes first, then the harness's old nudges
    and notices, navigation output, file reads, every other output, and the remaining harness notes,
    and what is evicted leaves a stub that names the call, its outcome and the handle. A call without a recorded result is rendered as such; a call
    that was cut off by an output limit, or whose arguments are not a JSON object, is never run or
    replayed, and the model is told so.

## 3. Shape

```
ferret (one binary, built from ferret-daemon)
  ferret daemon        long-lived local process; owns everything below
  ferret <command>     thin client over the daemon's HTTP API (loopback, bearer token)
  web UI             served by the daemon at /

crates/
  ferret-core    types, event log, blob store, weave/eviction, admission, observation, ledger + journal,
               harness-tag safety, config and paths                                   (sync, pure)
  ferret-model   OpenAI-compatible streaming client, retry across server relaunch, request limiter,
               mock server
  ferret-tools   Tool trait + registry, argument checking, built-in tools, process control and jobs,
               sandbox
  ferret-net     egress proxy, scope policy, chained audit file
  ferret-agent   runtime: sessions and their step loop, stop and finish gates, runtime tools,
               orchestration, HUD, packs, operator notifications, the monitor (§15)
  ferret-daemon  HTTP/SSE API, authentication, CLI, embedded UI
packs/         role packs: core (also built into the binary) and vr
ui/            static web UI (no build step), embedded into the binary — docs/UI.md
gui/           ferret-desk, a macOS menu-bar app around the web UI — gui/DESIGN.md
tools/         import-dsh.py: imports DSH sessions as ended, read-only ferret sessions
```

The command line (`ferret --help`): `daemon`, `up`, `down`, `status`, `open`, `run`, `chat`, `ls`,
`tail`, `send`, `stop`, `resume`, `compact`, `archive`, `rule`, `approve`, `gc`, `inbox`, `answer`,
`ledger`, `window`, `net`, `out`, `config`, `service` (the module documentation of
`ferret_daemon::cli` is its specification).

The state root is `~/.ferret/` (override `FERRET_HOME`), never inside a workspace. Every directory the harness
creates under it is 0700 and every file 0600, set at creation (the process umask is not changed, so commands
keep the user's umask in the workspace); at start the daemon also tightens the home, `keys/`, `sessions/`,
`missions/`, `blobs/` and `logs/` to 0700 when they exist with group or other access.

```
config.toml                          optional; every key has a default, unknown keys are errors
token                                0600, the API bearer token (64 hex)
keys/journal.key                     0600, HMAC key for ledger seals
keys/monitor.key                     0600, HMAC key of the monitor log and of keyed redaction tags (§15; not written yet)
monitor/log.jsonl                    the monitor's hash-chained, HMAC-sealed log (§15; not written yet)
monitor/inputs/<sha256>              the exact rendered input of each review, content-addressed (§15; not written yet)
daemon.lock                          0600, empty; locked by the running daemon, never removed
daemon.json                          {pid, bind, started_ms} of the running daemon
egress-probe.json                    the latest sandbox self-probe: {at_ms, view, report}, replaced atomically (hidden from commands)
packs/<name>/                        installed packs (one named core replaces the built-in one)
sessions/<sid>/log.jsonl             the session event log
sessions/<sid>/log.jsonl.damaged-<ms>   bytes cut off a damaged log
sessions/<sid>/meta.json             what the session is; fixed at creation except `archived` (and, once §15's keep-going is built,
                                     `keep_going`, a cache that the monitor log overrides: the log, not this file, is authoritative)
sessions/<sid>/status.json           its latest status
sessions/<sid>/net.jsonl             its egress decisions, hash-chained
sessions/<sid>/settlement.json       a child's settlement, kept for a delivery a restart cut
sessions/<sid>/queued/               operator rules, approvals, withdrawals not recorded yet
sessions/<sid>/jobs/                 jN.out, jN.status, jN.pid of its commands
sessions/<sid>/tmp/                  the session temp dir ($TMPDIR of its commands); emptied when the session ends for good or is archived
blobs/<aa>/<id>, blobs/<aa>/<id>.idx content-addressed tool output (id = SHA-256) and its line index
blobs/tmp/                           writes in progress, and blobs a collection is removing
missions/<mid>/journal.jsonl         the ledger journal of one mission
missions/<mid>/journal.jsonl.lock    its lock file
missions/<mid>/journal.head          its sealed head record
logs/ferretd.log                       the daemon's output when started by `ferret up` or as a service
logs/net-unattributed.jsonl          proxy answers that name no session, hash-chained
logs/box-counters.jsonl              per-minute deltas of the packet counters of each mission box's egress rules
logs/floor.jsonl                     the floor's events (decoy hits, vetoes, squatted lab ports), one JSON line each, synced
```

Files made atomically (the token, the journal key) go through a synced temporary file
`.<name>.<16 hex>.tmp` that is hard-linked under the final name; a leftover one is harmless and may be
deleted. Session ids are `s-…` and mission ids `m-…` (time-sortable). An id made only of ASCII letters,
digits, `-`, `_` and `.` (1 to 128 bytes, not starting with `.`) is used as a directory name; any other
id maps to `sessions/.unsafe-ids/<sha256>` (or `missions/…`), so a lookup for it finds nothing and
nothing can reach outside the home.

A **mission** is one goal pursued by one lead (root) session and the agents it starts. When the
lead's role ends explicitly the mission keeps a ledger, which the lead and all its agents share.

## 4. Events and the log (`ferret-core::event`, `ferret-core::log`)

`event.rs` is the normative schema; `log.rs` documents the file contract precisely. One JSON object
per line:

```
{"seq":12,"ts_ms":1794434009000,"author":"model","prev":"<sha256 of previous line>","kind":"model_response", ...}
```

- `seq` starts at 0 (`session_start`) and increases by one. `prev` is the SHA-256 of the previous
  line's bytes without its newline (the first line uses 64 zeros). `author` is `"user"`, `"model"`,
  `"tool"`, `"harness"` or `{"agent": "<session id>"}`. The `session_start` record carries the log's
  schema number (`event::SCHEMA`, now 1).
- Appends are a single write of a complete line followed by `sync_data` (`Durability::Always`, which
  every session uses). Intent is durable before side effects: a call's `tool_call` record is appended
  and synced before the tool runs in its turn. The one exception is the early start of side-effect-free
  lookups (§8): they may begin before their `tool_call` record exists, and their result is used only
  after it has been appended.
- Creating a log syncs its directory. Creating or opening a log for writing takes an exclusive,
  non-blocking advisory lock on the file, held for the life of the writer; a second writer, in this
  process or another, is refused (`LogError::Locked`). Readers take no lock.
- Opening a log never fails on damage. Reading stops at the first line that is incomplete, is not a
  JSON object with `seq` and `prev`, has the wrong `seq`, or has a `prev` that does not match.
  Everything after the good prefix (a torn final line included) is moved to
  `log.jsonl.damaged-<ms>`, the file is truncated to the prefix, and the session records an
  `interrupted` event describing the damage and continues from the last good record.
- A record of a kind this build does not know is read as `Event::Unknown`: it stays in the file as
  written, advances the chain, and is ignored by the weave and by every fold of session state.
- A line whose chain header is right but whose body this build cannot read otherwise (a value written
  by a newer ferret) is not damage: it is kept as an opaque record (also `Event::Unknown`), advances the
  chain, and is ignored the same way — unless the next line has the next `seq` but does not chain to
  it, in which case it is damage. A log with opaque records, or whose `session_start` carries a
  higher schema than this build's, can be read but is refused for writing (`LogError::Newer`) and
  left untouched, so the session is not run.
- `read_records`, `read_page` and `PageReader` read under the same stopping rule and change nothing.
  A `PageReader` keeps checkpoints of what it has verified, so that pages fetched in sequence cost
  time proportional to the page; the runtime keeps one per session for the 16 most recently paged
  sessions. A `PageReader` also hands out the stored line of every record it reads as
  `Event::Unknown`, and the API serves that line in place of the parsed record (§12), so such a
  record reaches clients with every field.
- A forked child's log starts with a byte-identical copy of its parent's lines up to the fork point,
  followed by its own `forked` record. Each line is checked as `open` checks it before it is copied
  (a whole line, not opaque, the expected `seq`, a `prev` that matches); when one fails, the fork is
  refused with a sentence naming that record and no child log is left, so a child never inherits a
  prefix that its next open would cut back together with its own records.

## 5. The weave (`ferret-core::weave`)

`weave(records) -> Weave` renders the stable request prefix. It is deterministic: same records,
same bytes. The module documentation of `weave.rs` is the precise specification (pairing, merging,
eviction actions, the protected region); this section is the overview. Rendering rules:

| Record | Rendered as |
|---|---|
| `session_start` | `system` message: the system prompt fixed at creation — the pack preamble, the role prompt, and an `# Environment` section (workspace, platform, sandbox, network) with nothing that changes between requests. The tool specs come from this record and never change mid-session. |
| `forked` | `user`-role `<harness kind="assignment" from="{parent}">` block holding the fork contract (the child's role, prompt and tools) and the brief. The records before it are the parent's and render exactly as they do for the parent. |
| `user_message` | `user` message, verbatim. |
| `harness_note` | `user`-role `<harness kind="{kind}">…</harness>`; with `from="{id}"` when another agent authored it (an assignment, a message from the lead). |
| `model_response` | `assistant` message: text and the complete tool calls, arguments verbatim. Reasoning is replayed according to `reasoning_replay` (`all` by default — measured against the server's chat template it stays in the prefix and costs nothing once cached — or `none`), fixed per session. Calls that are not complete (cut by the output limit, or arguments that are not a JSON object) are not rendered; a response that ended `aborted` or `error`, or holds neither text nor a complete call, is not rendered. |
| `tool_result` | `tool` message with the admitted text, in call order whatever order the results were logged in. A rendered call with no result (crash, in flight at a restart) renders `[no result recorded: the call was interrupted; its effects are unknown — check before retrying]`. |
| `child_settled` | `user`-role `<harness kind="agent-report" agent="{child}" outcome="{outcome}">…</harness>`; nothing for an `inline` settlement, whose report is the result of the call that waited for it. |
| everything else | not rendered. |

Consecutive `user`-role items are merged into one message (blank line between) so chat templates that
reject consecutive user turns still work, except that a `user`-role item directly after a `tool`
message starts its own message.

**Harness blocks** (`ferret-core::tagsafe`). Every `<harness …>` block, the resume block and the
`<harness-state>` block are built by `tagsafe`, never by hand. What a block embeds from the log is a
payload; at render time (stored records are never rewritten) the `<` of every `<harness` and
`</harness` in a payload, in any letter case, is written `&lt;`, so no payload can close its block or
open another. Attribute values have `"`, `<` and `>` escaped and line breaks written as spaces. Inside a
harness-built report, text the harness did not write is fenced line by line: `>` before each line, or
`  | ` before each further line of a list item (§9).

**Compaction.** The window of a long session is bounded by compaction, not by trimming. When a step's
request would reach `compact_at` (`[context] compact_at_tokens`; 0 = 40% of the model's window, never above
400 000), the session asks the model for a note, builds a table of keys for every output, file, agent and job
the log holds, and appends one `compaction` record. From then on the weave renders, after the system message,
one `<harness kind="compaction">` item and then only the records after the compaction's `upto_seq`. Nothing is
deleted: every output stays readable by its key (`read` with `out:<key>`) and `log_search` searches the whole
log. A compaction replaces the previous one; the epoch increments. Because the record is in the log, the
projection stays a pure function of the log, and the weave starts at the latest compaction, so its cost does
not grow with the age of the session.

The item holds, in order: a head (`Context was compacted at step N (reason)...`); the operator's messages up to
`upto_seq`, verbatim (the oldest cut to one line each when together they pass 20% of `compact_at`); the ledger
brief and frontier as they stood; pinned outputs, newest first, verbatim up to 10% of `compact_at`; the key
table; and the model's note, labelled as written by the model and not verified.

**Reasons.** `size` (the request is at or above `compact_at`; the size is the server's prompt count for the
latest request of the epoch plus what was added since), `refused` (the server refused the request for what it
carries or for its size: empty tail, headers-only note request), `stall` (the same step request hit the
profile's `stall_timeout_s` three times and its prompt is at least `compact_at / 2`), `operator` (`POST
/api/sessions/{id}/compact`, alias `/reweave`; `ferret compact`, alias `ferret reweave`; on an idle session it
compacts without starting a turn) and `fresh_start` (a lead's `finish` its verifier did not accept; empty tail,
the note request carries the verifier's objections). A compaction never fails the session and is never
skipped for being small.

**Tail.** `upto_seq` is the seq just before the first record of the recent tail: the last whole steps whose
estimated size together is at most 15% of `compact_at`, at least the last whole step when that alone is within
50%, else empty. The tail is empty for `refused`, `fresh_start` and an operator compaction right after a
refusal (what the server refuses may be the newest output).

**The note request.** The window exactly as the last step request sent it (so the server's cache serves it),
plus one user message (`texts::COMPACT_PROMPT`; for a fresh start also the objections), the same tools,
`max_tokens` 12 000, recorded as `model_request{purpose: compact}`. For `refused` and `stall` the window is first
reduced to headers only (each tool result to its first and last line, each agent report to 2 000 characters).
Keys the note cites are checked: an `out:` handle must belong to a stored output of the session, a ledger id
must exist. Unknown ones get one retry; still unknown, they are replaced by `[unknown key]` and listed in
`dropped_keys`. A failed, cancelled or empty note request gives `note: None` and the compaction goes ahead.

**The key table** is built by the harness, deterministically, from the log, the ledger and the previous
compaction's table (`ferret-core::compaction`): outputs (the ones the ledger cites, the note cites, the last 40
calls before the tail and the previous table's rows; at most 400 rows, 800 with cited ones; the rest are counted
in a "not listed" line), files changed by `edit`/`write` (shell commands are not tracked), agents, and jobs
still running.

**Old logs.** `reweave` records written before compaction existed still deserialize and render exactly as they
did (evictions, brief, digest) until the session's first compaction; no new `reweave` record is written, and a
config's old `[context]` keys (`target_tokens`, `floor_tokens`, `keep_recent_steps`, `stub_tail_lines`) are
accepted, ignored and warned about at startup (`target_tokens` is read as `compact_at_tokens` when that is
absent).

The log can be paged backward: `GET /api/sessions/{id}/records?before=<seq>&limit=n` returns the n records
before `seq`, oldest first, with `prev_before` (null at the start); `after` and `before` together are a 400.
Compactions happen only between steps (or while idle, on operator request), never while a tool call is
outstanding. The model can `pin` a result it wants kept in view.

**HUD (ephemeral tail).** Not part of the weave. Each step request ends with one `user`-role message
`<harness-state>…</harness-state>` (`ferret-agent::hud`) that is never part of the stable prefix, so the
next request diverges from the cache only after the previous last stable message. It is stored as a
blob named by the request's `model_request.hud`. It carries, each section only when non-empty: the
current time (UTC, minutes); the mission state from the ledger brief (§7); where the work stands (what is established, ruled out with evidence, only set aside, open, and the attempts run); command outputs with at
least `agents.unviewed_min_lines` (20) lines never shown; calls repeated with the same arguments and the
same output; reads and command results that a later write of this session made out of date; running
jobs and agents; ledger questions waiting on the operator; and, only in the last stretch of a step or
time budget, one heads-up to wrap up — with no running count, so a rising number is never shown. It
never mentions context size, message counts or elapsed session time. It states facts the harness holds
and carries no guess: a repeat is listed only when the call and its result were the same, byte for
byte (an advisory "similar outcomes" line was tried and removed: a guess beside the exact signal
weakens both).

**Prefix guard** (`ferret-core::prefix`). For each step request the session hands the stable messages to
`PrefixGuard::check`, which compares them with those of the previous request: unless the epoch
changed, the previous stable messages must be a prefix of the new ones. The one allowed difference is
text appended to the previous request's last stable message (a request whose reply was never recorded,
followed by a user-role item that the weave merges into it), which keeps everything the server cached
but its closing tokens. A violation appends a `cache_break` record naming the first differing message.
Opening a session primes the guard with the weave of its records up to the last `model_request`, so
the first request after a restart is checked like any other; when that weave no longer hashes to what
the record stored (an upgrade changed the rendering), one `cache_break` is appended saying so.

## 6. Admission (`ferret-core::admit`)

The module documentation of `admit.rs` is the precise specification; this is the overview.

Every tool output is normalised (invalid UTF-8, terminal escape sequences, carriage-return
overwrites and control characters are handled without changing the number of lines) and stored whole
in the blob store first. `admit` then builds what the model sees — always an envelope:

```
[bash · exit 1 · 2.4s · 18412 lines · CUT · out:7f3a9c1e2b4d6f80]
…body…
[end of bash output · exit 1]
```

- the header is the tool, the outcome and the tool's other facts, the line count, `CUT` when the body
  is a cut, the normalisation notes when any (`3 terminal escape sequences removed`, …) and the handle:
  `out:` and the first 16 hex characters of the blob id (any unambiguous prefix of 8 or more is
  accepted back);
- at or below `max_inline_tokens` (default 60 000 estimated tokens, and never more than an eighth of
  the session's window: `min(max_inline_tokens, window / 8)`, computed from the session's window at
  each call, so a 128k model admits 16 000) the body is the stored text, unmodified;
- above, the body is the first `head_lines` and last `tail_lines` (defaults 400 / 400; halved until
  they fit when they would cover everything) around a marker that names the omitted line range, its
  size, that nothing was discarded and how to read it, followed by a *pattern scan* of the omitted
  region (lines matching error-like patterns, with their line numbers, at most `salient_max` (40)
  spread evenly, labelled as a text match, not a reading). In a cut body, lines longer than
  `max_line_chars` (4 000) are cut with an inline `…[+N chars]` marker. Binary output is described
  (`binary data, N bytes, starts with …`), not inlined; output is binary when NUL bytes are more than
  1% of it or most of its first 8 KiB is not text — a stray NUL in a text output is escaped as `\x00`
  and the output stays text. Empty output is `(no output)`.
- results that store nothing of their own (views such as `read`, `out_read`, `out_grep`, and plain
  messages) carry the same header and footer around their text, without the admission's line count
  and handle (their facts state the range shown; a `read` names the handle of the file text it
  stored). They obey the same bound: a view holds at most `max_inline_tokens` worth of characters
  (`AdmitPolicy::view_chars`), ending at a whole line with `window ended at line N …; continue with
  start N+1`, and `out_grep` stops adding match groups at the bound and says how many it left out. A
  view or message that still exceeds it is cut by the harness at a line boundary, with the handle
  (`ferret-tools::finalize`). An oversized result in the recent region could not be folded and made
  every later request overflow.

The outcome is stated first and last, so it is adjacent to wherever the model is reading. The lines
shown are recorded on the `tool_result` (`meta.shown`); views record which blob they showed
(`meta.of_blob`) and which of its lines. `ferret_core::observe` folds these into "which lines of this
output has the model been shown", which drives the HUD's list of executions with unseen output.

Token estimates use `TokenEstimator`, a chars-per-token ratio calibrated against the server's
reported `prompt_tokens` after every request (start 3.3).

## 7. Ledger (`ferret-core::ledger`, `ferret-core::journal`)

The module documentation of `journal.rs` and `ledger.rs` is the precise specification.

**Journal.** One journal per mission, `missions/<mid>/journal.jsonl`, one entry per line:
`{n, ts_ms, session, from_user, op, …the op's fields, mac}` (the op is flattened under its `op` tag;
an evidence op's own session is stored as `evidence_session`). `mac` is
hex(HMAC-SHA256(key, previous mac ‖ the entry's bytes as stored, without the `mac` key)), with 64
zeros before the first entry. Verification recomputes over the bytes on disk.

- An append takes an exclusive lock on `journal.jsonl.lock`, reads and verifies the whole journal,
  folds it, checks the op against the rules below (and the caller's own check), writes one line and
  syncs it; so ids are allocated race-free across processes. A write or sync failure truncates the
  file back; when that fails too the error says the entry may or may not be there
  (`JournalError::Unconfirmed`), and the model is told to look before repeating the call.
- **Head record.** After every append, while the lock is held, `journal.head` is rewritten atomically
  with `{n, mac, seal}`, the seal an HMAC over a label, the mission directory's name, `n` and `mac`. A
  head with a valid seal requires entry `n` to exist with exactly that mac, so removing the last
  entries, deleting the journal, or putting another mission's journal (and head) in its place is
  detected. The journal may be ahead of its head by entries that verify (a crash between the two
  writes); the next append repairs it. A journal without a head (written before heads existed) is
  accepted at any length and gets one at its next append. So the head detects truncation and
  substitution only while it is in place: deleting `journal.head` together with the last entries (or
  putting another mission's journal in place without a head) is not detected, deleting the journal
  and the head together reads as a mission that never had a ledger, and restoring an older journal
  together with its older head rolls the mission back unnoticed. Anyone who holds the key can forge
  everything.
- **Torn tail.** Bytes after the last newline (a crash or full disk mid-append) are ignored on read
  and removed by the next append. A complete line that fails verification makes the journal
  `Tampered`: every ledger write refuses and the ledger view reports it; the agent cannot repair it.
- **Newer entries.** An entry with a valid seal whose op this build cannot parse is kept in the chain
  and skipped when folding; appends are refused (`NewerVersion`) and the model is told that ferret must
  be upgraded before the mission can continue. Reads do not hide this: the ledger view (`LedgerView`:
  `skipped`, `skipped_detail`, `torn_tail`, `ahead_of_head`) reports skipped entries, an ignored torn
  tail and entries the head record does not vouch for; `ferret ledger` and the web UI show a line for each
  that is present, and the state block tells the model how many entries are not shown.
- **Key.** `keys/journal.key`: 32 random bytes as hex, created 0600 (inside `keys/`, which is 0700 like the ferret home) by
  publishing a synced temporary file under the final name with a hard link and syncing the directory,
  so a crash never leaves a partial key and two creators end with the same one. An existing file that
  does not hold 64 hex characters is an error and is never replaced; an empty one tells the operator to
  delete it only if no mission journals exist, otherwise to restore it from a backup.

**Who writes it.** A mission keeps a journal when its lead's role ends explicitly (`termination =
"explicit"`); the lead and every agent it starts write to the same journal, each entry naming its
session, and every agent's HUD shows the mission state. Sessions of a role that ends freely (`chat`)
have none.

**Records.** `LedgerState::fold(entries)` is the only reader. Record kinds: goal, constraint (and its
retirement), plan step, decision, dead end, claim, evidence, approval, question (and its answer),
finish claim and finish verdict. The schema and the fold also know obligations and approval uses; no
tool or runtime path in this version writes them (an open obligation would block `finish`). Rules
enforced on write (`LedgerState::validate`):

- the goal, constraints and their retirement, approvals and answers to questions come only from the
  operator (`from_user`); the model has no tool that writes them. The first user message of a mission
  sets the goal;
- a plan step can be `done` only with a note saying how it was verified or with evidence ids, and
  `dropped` only with a note; a claim can be `supported` only when attested evidence supporting it is
  attached, and `refuted` or `withdrawn` only with a note;
- a finish claim is refused while the ledger has open items: plan steps todo or doing, open claims,
  unanswered blocking questions (and open obligations);
- records are never edited: updates are new ops.

Three further records. None has a model-facing id except the scope grant's `s1…` in the Markdown view;
the first two are singletons.

- **Goal-met claim** (`goal_met`, written by `GoalMetSet`, model-authored). A harness-held claim about
  whether the goal is met, separate from the goal text (operator only) and from `claims`: it is never
  counted among open claims and never blocks `finish`. It is absent before a goal is set and `open` from
  the `GoalSet` on; its other states are `supported` (the goal is met) and `refuted` (the goal cannot be
  met as stated). There is no withdrawn state and `open` is never a write target, so the model can move
  it toward a conclusion but never retract it. A write needs a goal, a note, and cited evidence ids that
  all exist and are attested and supporting, at least one of kind `execution`, which is a run (a basis
  of analysis, reads or reference data alone is refused with a sentence that names each cited record's
  grade and tool and says why it is not a run: run the target and cite the run). A concluded claim may be written again only with the other
  terminal state and at least one execution evidence record added after the entry that set the current
  state. A later gate and verifier check the claim; the ledger only holds it. The one way back to
  `open` is the harness's (`GoalReopen {finish}`, which no tool of a model writes): it records that a
  verifier did not accept the finish that rested on the conclusion (§8, fresh start). It must name the
  latest finish claim, rejected and not yet used to reopen, and a concluded claim; an entry that names
  anything else changes nothing, so a forged one cannot retract a conclusion. A reopened claim may be
  concluded either way, but only citing execution evidence recorded after the reopening: what was
  shown before the rejection cannot conclude it again.
- **Operator release** (`release`, written by `OperatorRelease`, operator only). The operator accepts the
  result short of the goal and the work may stop. A reason is required, a goal must be set, and only one
  release is recorded. It never changes `goal_met`; the views show it as `released by the operator (goal
  not established): <reason>`. Never evicted.
- **Scope grant** (`scope_grants`, written by `ScopeGrant`, operator only). The network hosts the
  operator authorized for the mission, with an optional note: the ledger's audit account, not the
  enforcement (the proxy and the configuration own host syntax and policy). The list must be non-empty,
  each entry non-blank and free of whitespace and commas (one host per entry); hosts are kept as
  written. `LedgerState::granted_hosts()` returns all hosts granted so far, de-duplicated ignoring ASCII
  case, in first-seen order, leaving out a host revoked after the grant that named it. Never evicted.
- **Scope revoke** (`scope_revokes`, written by `ScopeRevoke`, operator only). The operator withdraws one granted
  host, written as it was granted (ignoring case), with a reason (`no reason given` when the operator gave none). A
  host that is not granted is refused here with a sentence that lists what is, and names the covering wildcard grant
  when there is one: the runtime records only grants, and revokes any other host (a carve-out of a wildcard, of
  `mode open`) without a record, in the mission's revoked-hosts file. A later grant of the host grants it again.
  Never evicted; the Markdown view lists them as `v1…`.

`brief()` shows, right after the goal, `Goal status: open (not yet concluded)` / `met — <note>
(evidence: …)` / `cannot be met as stated — <note> (evidence: …)`, the release line when present, and
`authorized hosts: a, b, c` (or `none granted`). `render_markdown()` has the sections Goal status and
Network scope. A journal written before these records existed folds unchanged; the new state fields
default to empty.

**Evidence** (the `evidence` tool, `ferret-agent::rtools::ledger`). The model names a claim, a stored
output by handle, a line range and a note, and either a quote or nothing more (a quote by lines, below).
The harness:

1. finds the quote in the stored text by its text, with no line numbers (`start` only picks one place when
   the text occurs more than once: the call is refused with every place listed as `line {n}: {line}`, at most
   10, and "Add `start` to say which."). A quote that does not match exactly but matches in exactly one place
   once runs of whitespace are collapsed and line ends count as one space is taken, as the whole lines it
   lies on, and the result says "matched lines 12-14 ignoring spacing". A quote with `start` and `end` is
   still checked against those lines, and with neither quote nor lines the harness takes the lines
   themselves (below);
2. finds the producer of the output among the mission's sessions (a session's own records only):
   the tool call whose result stored it; for a `read`, the call that stored the file text its header
   names; for the complete output of a background job, the call that started the job. A view
   (`out_read`, `out_grep`) stores nothing of its own, so a quote taken from one cites the output it
   viewed and is judged by what produced that output. An output no call of the mission produced is
   refused;
3. accepts only observations: an output produced by a runtime tool (everything in `rtools::NAMES`:
   the ledger tools and `log_search` play the model's own words back, the agent tools return another
   agent's text) or by a tool of class `State`, `Terminal` or `Write` (the diff `write` and `edit`
   return) is refused. The rule is one function, applied to every quote of `finish` too (a child's and a
   lead's): a quote of a ledger, a log search, an agent's report or a diff of the model's own edit is
   refused with `Nothing was delivered.`;
4. records `{claim, kind, supports, session, call_id, blob, lines, quote, note, attested: true, tool,
   grade}`, where `tool` and `grade` are the producer's name and evidence grade (below), `kind` is
   `execution` exactly when that grade is `run`, and `static` otherwise, and `quote` is
   the verified text without line-number prefixes. A quote that is a part of a line is recorded as the
   complete line or lines it lies on, with their numbers (a window of them on long lines, below).

**Evidence grade** (`ferret-core::event::EvidenceGrade`). What a quote can show is decided by the harness
from what produced it, never by the model: `run` (something was run and its behaviour observed: a
command, a request, a debugger, an oracle), `analysis` (a tool's analysis of something it did not run: a
dependency scan, a decompilation, cross-references), `read` (a file, a page, a listing) or `reference`
(data about the world rather than the target: a CVE or advisory record, a page from a reference host).
The class of a tool is not enough: `dep_scan`, `bin_decompile` and `bin_xrefs` are `Exec` tools, since
they run a scanner or a backend, but what they produce describes the target without running it, and a
model that concludes on a scanner's "reachable" label has shown nothing about what the target does. So a
tool states its grade in its result's meta (`META_EVIDENCE_GRADE`): those three say `analysis`; the CVE and
advisory tools, and `web_fetch` when its last hop used the reference client, say `reference`. A result that
states none is graded by class, `run` for `Exec` and `read` otherwise, which is what the harness did before
grades existed, so an old log grades as it did, with one exception: a result of one of the six tools that
state a fixed grade (`event::GRADED_ANALYSIS_TOOLS`, `GRADED_REFERENCE_TOOLS`) gets that grade even from a
log written before they stated it, so a scan stored before an upgrade does not become a run by being cited
after it. Evidence records already written stay as they were: one recorded from a scan before the upgrade
is still `execution`. The key can only lower a grade: `run` counts only on an
`Exec` result, and an unreadable value is `analysis` on one. The producer index carries the grade, the
evidence record stores it with the tool's name, and `kind` follows from it. Every rule that asks for
execution evidence keeps asking for `kind: execution` and therefore for a run: concluding the goal (and
concluding it again after a reopening), settling a verifier's objection, and the progress that resets stuck
detection (§8). Analysis evidence can still support a claim. Where the model or a verifier weighs
evidence, each record names its grade and tool (`e1 run by bash`, `e2 analysis by dep_scan`): in the
`evidence` result (which adds, for analysis and reference, that it is not a run), the brief's claims and
goal status, the refusal of a `conclude` that cites no run, and the evidence lines of a verifier's
assignment (the finish verifier's and `verify`'s); the ledger Markdown and the journal summary show them too.
Entries written before grades carry none and are shown by their kind (`run`, `read`). The grade is a fact
about the producing tool, not about what a command did: the same scanner or decompiler started through
`bash` (or `pty_exec`, `box_exec`) is a `run`, since the harness does not read commands to guess what they
are. What stands against a "run" that only printed a scanner's verdict is the verifier, which sees the
quote and its source.

**Quote check** (`observe::check_quote`, also used for the quotes of `finish`). Both sides are prepared
the same way: trailing whitespace is removed from every line, and blank lines at either end of the
quote are ignored. The quote is looked for as written. Only when that fails (or finds only a fragment
that is too short or inside a word) and every non-blank line of the quote starts with a line-number
prefix as the read tools print them (`N:`, `N-`, `N|`, `N│` or `N<TAB>`, the numbers increasing), the
prefixes are removed
and the rest is looked for, and each number must then be the real number of the line its text is on.
An occurrence counts only when it spans whole lines or has at least 8 non-whitespace characters and sits
on token boundaries: when the quote begins (ends) with a letter or digit, the character before (after) it
in the line is not one: `0 failed; 0 ignored` is not found inside `10 failed; 0 ignored`, and the model is
told that the text occurs only inside a longer word or number. The text recorded and shown as the
attested quote is the complete line or lines the accepted occurrence lies on when they have at most 300
characters (`observe::QUOTE_RECORD_CHARS`); on longer lines it is the occurrence, whole, with as much of
the lines around it as fits in 300 characters and `…` where text was left out, so the quoted text is
always shown and the record stays bounded. There is no other leniency: case, indentation, inner spacing
and punctuation must match.

**Quote by lines** (`gate::check_quotes`, `observe::lines_as_quote`). Retyping is what fails most in a
quote (a changed space, a cut line, a paraphrase), and each failure costs a step, while the numbered
views (`out_read`, `out_grep`, `read`) give the model line numbers for nothing. So the text of a quote
may be left out (`quote` of `evidence`, `text` of a `finish` quote: absent, `null` or blank): the quote
is then the lines `start`-`end` as the stored output has them, trailing whitespace removed and blank
lines at either end left out. Nothing is retyped, so nothing can be mistyped, and what is recorded is
the output's own text. With no text to pin the place the range is taken at its word: an `end` past the
last line is refused rather than clamped, and so are a range of more than 20 lines
(`observe::REF_QUOTE_MAX_LINES`), one of blank lines only, and one whose text has more than 2000
characters (`REF_QUOTE_MAX_CHARS`); a quote is the lines that show a point, and a range costs nothing to
widen. The producer rule (point 3) holds for it as for any quote. What this gives up is the check of
the numbers against a text: a miscounted range records the neighbouring lines. So `evidence` plays back
what it recorded (`Recorded from {handle}, lines {a}-{b}, as stored:` and the lines), and the tool
descriptions say to leave the text out only with line numbers read from a numbered view. A quote given
with its text is checked as before.

**Views.** `LedgerState::render_markdown()` is the full Markdown view (the `ledger` tool, the API's
`markdown`, `ferret ledger`). A mission whose lead keeps a ledger but has written nothing yet has an
empty one; for a mission whose lead keeps none the API answers `No ledger: this mission's lead does
not keep one.` `LedgerState::brief()` is the compact text of the HUD and of the compaction
brief: goal, constraints and approvals are the operator's words and never cut; every other line is
cut at 400 characters; it shows the last 12 decisions and the last 20 dead ends, each list starting
with `(N older not shown: d1–d3; call `ledger` to read them)` when older ones are left out. The HUD is
the last message of every request, never cached, so lists that only grow are capped the same way:
every todo and doing plan step but only the last 5 done ones, every open claim but only the last 10
settled ones, and the last 20 open obligations, each with `(N older done|settled|open not shown: p1–p9,
p12; call `ledger` to read them)`. Uncapped, a 504-step mission's brief reached 65 done steps and 74
claims and its HUD grew from 27 KB to 80 KB, about 20 000 uncached tokens at every step.

Children read the same current mission journal through `ledger` and their request HUD, including
fresh children whose assignment omits the goal or constraints. A worker may append notes and create
claims, then update and attach attested evidence to claims created by that child. The journal's append
lock protects this ownership check. Mission plans, shared obligations, standing instructions and
approvals remain with the lead; operator input addressed to a child cannot change that shared state.
A verifier has read-only ledger access and returns its observations through its report or verdict.
An unreadable mission journal stops a child before another model request.

## 8. Agent loop and stop gate (`ferret-agent::session`, `ferret-agent::gate`)

The module documentation of `session.rs` is the precise specification of the loop; `gate.rs` and
`rtools/terminal.rs` specify the gates. One task per session:

```
idle: wait for an input (user message, inbox answer, agent report, job end, agent message,
      resume, operator rule / approval / withdrawal, compact, stop)
turn (turn_start{trigger}):
  step:
    cancellation check
    drain arrivals (anything queued is recorded now; nothing starts a turn)
    budget check → note, then park / settle after 2 more steps
    stall check → note
    compaction check (§5)
    request = weave(log) + HUD → request slot → stream (lookups may start early, below)
    reply:
      ended with an error                → the turn fails
      complete tool calls                → run in call order; a terminating tool's effect ends the turn
      calls with malformed arguments     → not run; one nudge note each
      finish_reason = length             → "output cut" note → next step
      no tool calls                      → stop gate
turn_end{reason}   yielded | finished | asked | blocked | waiting | stopped | parked | budget_exhausted | error
```

**Queued messages.** A user message sent `after_turn` while the lead runs is kept in the session's `queued/`
directory (not in the log). When the turn ends the session records the queued messages in order as `user_message`s;
the first starts the next turn and the rest arrive in its first request. They can be listed, edited, removed or sent
now (as a steering message) until then. A stop leaves them queued until the next resume or message; archiving
discards them.

**Idle inputs.** A user message is recorded and starts a turn. An inbox answer resolves the item
(answers to questions and blockers are also recorded in the ledger) and, when not blank, starts a turn
with the answer as a user message; a blank answer to a non-blocking item is a **dismissal**: it
resolves the item without a user message or a turn, a dismissed question or blocker is closed in the
ledger with `(dismissed by the operator without an answer)`, and the model gets a note that no answer
will come. Operator rules, approvals and withdrawals are recorded at once — a ledger entry when the
mission keeps one, and a protected note authored by the user that stays in view — and start no turn.
An agent report and the end of a job are recorded and start a turn only when the last turn ended
`waiting` or `yielded` (a job end is announced in a note unless the model already saw how it ended
through `job_wait`). A message from the lead reaches a child as a note authored by the lead.

**Stop** is sticky. Stopping a session cancels its turn, kills its jobs and stops its agents; a running
tool returns its own result before `interrupted` is recorded. A child that is stopped settles
`stopped`. A root stopped while idle after a turn that ended `waiting` or `yielded` records
`interrupted` and a `stopped` turn end, so the reports and job ends the stop causes are recorded
without starting a turn; only a user message, an inbox answer or a resume runs it again. A stop found
among inputs queued during a turn cancels the turn at the next step. The next turn begins with a note
saying the previous one was stopped, by the operator during a turn, between turns, or by a restart.

**Tool-call validation** (`ferret-tools::schema`). An unknown tool gets an error result naming the
nearest tool names. Arguments are checked against the tool's parameter schema: an unambiguous shape
error is repaired and the repair is reported (`read "12" as the integer 12`); anything else is refused
with the argument, what was received and what is expected, every problem at once; unknown arguments
are never silently dropped. After a call that ended the turn, the reply's remaining calls are refused
unrun. A call to a tool outside a forked child's role (its parent's tool list is in its prefix) is
refused as not part of its assignment.

**Malformed calls.** A call that has a name but whose arguments are not a JSON object, in a reply not
cut by the output limit, is not run, gets no `tool_call` record and is never replayed to the server.
A nudge note per such call names the tool, gives the parser's error with its position, shows the
arguments received (cut at 600 characters) and asks for the call again; it is written after the
results of the calls that ran. A reply whose only calls were malformed, and an output-limit reply with
no complete call, count in the same counter as the stop gate's nudges; one past `agents.max_nudges` a
lead parks and a child settles `failed`, each with a text naming the cause. The counter returns to 0
on any tool result with status `ok`, a user message, or a new turn.

**Order and early starts.** Calls run in the order of the reply, one at a time, with one exception
(`tools.speculate`, default true). Tools opt in through `Tool::speculative`: `read`, `glob`, `grep`,
`out_read` and `out_grep`, which only read local state and have no effect outside the harness. While a
reply streams, such a call starts as soon as the next call of the reply begins
(`StreamEvent::ToolCallReady`, never sent for the last call), provided every earlier call of the attempt
was ready and is of such a tool (a gap, or any other tool, ends early starts for the attempt), its
arguments pass `ferret_tools::prepare`, and fewer than 8 early tasks are running (discarded ones count
until they have ended). It runs in a task of its own, under the id the reply will keep (the server's id
when it is non-empty and unused, else a fresh `call-…`), with a cancellation token under the turn's and a
`FileTracker` of its own. When the reply is in, the rest of its leading run of such tools starts
together. The in-order loop then **claims** each early run whose index, tool name, arguments (byte for
byte) and id match the call: it appends the `tool_call`, awaits the run, moves the file records the run
staged into the session's tracker, and only then stores and admits the output (`Ran::finish`, with the
estimator as calibrated by the finished reply); the `tool_result` carries `meta.early_ms`, how many
milliseconds the call started ahead of its turn (not shown to the model). Early runs are **discarded**
without a record on a new attempt (a retry), a failed request, a stop or cancellation, the end of the
session, or when the finished reply does not hold the call byte for byte (other name or arguments,
fewer calls, cut by the output limit, malformed); a discarded read never lets a later `write` or
`edit` through. No early task outlives its step. Every other call — `bash`, `write`, `edit`,
`web_fetch`, the CVE tools, the runtime tools — and every call after one of them runs alone, in its
turn, so it sees what the calls before it did. Records and what the model sees are those of running
every call in place, except timings, session-made call ids and `early_ms`. With `speculate = false`
every call runs after the whole reply has arrived, one at a time. Counts of early starts are logged at
debug level at the end of each turn.

**Stop gate** (`gate::on_yield`). When the model replies without a tool call:

- role termination `free` (interactive chat): the turn ends `yielded`;
- role termination `explicit` (lead, worker, verifier): the harness appends a nudge note saying the
  reply delivered nothing and the turn has not ended (and that text shaped like a tool call is never
  executed), listing for a lead the ledger's open plan steps, obligations, open claims and
  questions waiting for the operator (at most 12) and what is still running, and naming the terminating tools the role
  has. After `max_nudges` (3) consecutive nudges without progress a lead opens a blocking `parked`
  inbox item (with notification) and the turn ends `parked`; a child settles `failed`.

Terminating tools: `finish {answer, quotes?, not_established?, evidence?}`, `ask_user {question,
options?, blocking?, meanwhile?}` (leads only; `blocking` defaults to true, and `meanwhile` is required
when it is false), `report_blocker {class, what, tried, needs}` (class `needs_approval`, `needs_input`,
`environment` or `impossible`; there is no class for context or elapsed time), `wait {reason?}` (refused when no job or agent is running), and for verifiers
`verdict {accepted, objections?, opened}`. `verdict` is refused while the verifier has a running job
(`job_wait`, or `job_kill` where the role has it): a check it has not seen end cannot support a verdict.

**Finish gate** (`rtools::terminal`). It fails closed: a lead's result reaches the operator as finished
only when every check passes and, where verification is required, a verifier accepted it.

- `answer` must not be blank, and each quote (`{handle, start, end, text?}`; without `text` it is a
  quote by lines) must pass the quote check and quote an observation (the rule of `evidence`, §7).
- `finish` is refused, in a lead and in a child alike, while a background job of the session or an
  agent it started is running; the refusal names them and says what to do (`wait`, `job_kill`,
  `agent_stop`; `job_kill` and `finish` can go in one reply). This is live state, not ledger
  obligations; the finish gate's own verifier does not count.
- A child's `finish` delivers its report to its parent (§9).
- The goal-met pre-gate. In a role with explicit termination, `finish` is refused in the same step,
  before a finish is recorded, a verifier started or an inbox item opened, while the mission has a goal
  and the goal-met claim (§7) is not concluded; a nudge note lists the routes the ledger still shows
  open (or, when it shows none, asks for three untried approaches), says to call `conclude` once a run
  shows the goal met, and names the role's ways out when stuck (`ask_for`, `agent_spawn`,
  `report_blocker`); outside a solvable pack it adds that a well-evidenced `unreachable` conclusion is a
  reportable outcome. The ledger, not the wording of a reply, decides whether a stop is a
  deliverable. Stuck detection: a lead's `finish` refused before a verifier runs (this gate or the
  open-items check) twice in a row with no new attested execution evidence (a run, §7) opens one non-blocking
  `Question` inbox item for the operator (Keep working / Narrow the goal / Release the mission, plus
  Conclude unreachable outside a solvable pack); the model is told it was opened, never given a count. `conclude {status: met|unreachable, note, evidence}` writes the goal-met claim (the
  ledger checks the evidence, §7); `unreachable` is also refused while a plan step is open, so every route
  is closed first, and the verifier is then told to name one untried route or get one step further, not to
  confirm impossibility. A mission the operator released (`OperatorRelease`) may finish without a
  conclusion; it is delivered as `[closed by operator, goal not established]` and is not verified. Free
  termination roles are not gated.
- Findings tied to traffic. A role with `require_traffic = true` (the finishing roles of `ctf`, `redteam` and
  `vr`) cannot `finish`, or `conclude` with `met`, while a claim the answer relies on (the supported claims the
  `finish` evidence cites, or every supported claim when it cites none) names a network host that none of the
  claim's attested, supporting evidence reached. The hosts a claim names come from `ferret_core::target::claim_hosts`:
  its `assets` (new optional field of `claim`; host, service and endpoint assets count, file and identity do not),
  URLs in its text, and, once a mission has a target, hosts of its text inside the target's scope. A host is reached
  when that evidence cites a call during which an exchange with the host (any port) was recorded with a status, or
  quotes the blob of such an exchange. The refusal names only the tools the role is shown:
  `finish cannot be accepted yet: c3 names api.acme.test, but none of its supporting evidence reached it. Cite the
  evidence of a call that did (http_send, web_fetch, or a command while interception is on for this mission;
  interception is off), or take the host out of the claim.` A mission the operator released is not gated.
- A lead's `finish` is refused while the ledger has open items (§7); otherwise a finish claim `f{n}` is
  recorded. Verification is required when the role has `verify_finish` and the config's
  `agents.verify_finish` is on (default). Without it the result is delivered marked `[not verified]`.
  With it the harness starts the role's verifier (§13) itself — not limited by `may_spawn` or
  `max_children` — in a fresh, read-only session, with a brief holding the answer, what the lead says
  it did not establish, its quotes and the ledger evidence (with handles) of the finish and of every
  supported claim, and the instruction to try to refute it. The verifier's `verdict` must list in
  `opened` outputs that its own session produced or opened, including at least one of the handles its
  assignment names, and a rejection must carry objections.
  - accepted: the verdict is recorded and a `finished` inbox item is opened with the answer, `Not
    established (stated by the lead):`, `Quoted support (checked against the stored output):` and
    `[verified by s-…]`; the turn ends `finished`;
  - rejected: the verdict is recorded and `finish` returns the objections as an error; the lead works
    on;
  - rejected, continued: each objection is opened as an `objection` obligation, which holds every later
    finish until execution evidence (a run, §7; a scan or a decompilation does not settle it) is recorded after it (the harness settles it then, at the next
    finish); answering an inbox item, rewording the result or finishing again settles nothing. From
    `MAX_FINISH_REJECTIONS` (2) rejections counted since the latest accepted finish, each rejection also
    writes a non-blocking note (`texts::finish_rejected_notice`, with no count; none when the session
    starts afresh, since the fold would take it out of view again); nobody is asked and the session
    works on until its budget;
  - rejected, started afresh (`agents.fresh_start`, default on). A session that goes on from a rejection
    with its own account of the attempt in view (the answer it gave, the conclusion it drew, the
    reasoning that led there, replayed at every step) tends to defend that account or to give up again.
    So every rejection also (a) reopens the goal: a concluded goal-met claim goes back to open
    (`GoalReopen`, not after an operator's release), and the ledger accepts a new `conclude` only on
    execution evidence recorded after the reopening; and (b) compacts the lead's window once the reply's
    calls have their results: one `compaction` with the reason `fresh_start`, an empty tail, and a note request that
    carries what the verifier objected to (`texts::compact_objections`: the rejected result is not listed under
    Established). The next request starts from the compaction item: the note, the key table (the attempt's outputs
    are rows in it) and the ledger, where each objection stands as an open obligation. The item never says that a
    finish was made or rejected beyond the objections.
    Nothing leaves the record: the attempt stays in the log and its outputs in the store, so
    `log_search`, `out_read` and `out_grep` reach them, and the operator sees all of it. With the option
    off the conclusion stands and the rejection stays in view as the result of the call;
  - a verifier that cannot be started, or ends without a verdict, is a fault of the harness: a fresh
    one is started up to two more times; if none runs, the finish stays recorded without a verdict, a
    non-blocking note labelled an infrastructure fault is written, `finish` returns an error saying so,
    and nothing is delivered as finished or opened for the operator;
  - a shutdown or a crash during verification records nothing for the call; after the restart a
    `finish` made again with the same brief joins the verifier that was cut, or takes the verdict it
    gave, instead of starting another. The verifier is marked as the gate's, with its brief, in its
    own `meta.json` before its first turn, so a crash cannot turn it into an ordinary agent.

Only `report_blocker` (objective class), budget exhaustion, the operator's own release and, once it is
built, ferret review (§15: the monitor's pause of a mission, whose item the operator answers) can park the
operator: a rejected or unrunnable verification never opens a blocking item, and an operator's answer to
an inbox item is never a release: it does not conclude the goal, settle an objection or move the count
of rejections.

**Budget.** A session's budget is `max_steps` and/or `max_minutes` (a child's from its assignment, at
most `agents.child_max_steps` / `child_max_minutes`, 200 / 120 by default; a root's from its creation,
none by default). When one is reached the session gets a budget note; two steps later a child settles
`budget_exhausted` with its last reply, and a root opens a blocking `parked` item and its turn ends
`budget_exhausted`. The next turn the operator starts for that root (message, answer, resume) grants a
fresh budget of the configured size, counted from that turn, and the model is told so.
Schema 2 records active-time intervals: limiter queues, retry backoff/outages and idle turns do not
consume minute budgets. After a crash, an interrupted active interval closes at the latest durable
pre-interruption timestamp; unknown time after that checkpoint is excluded. Schema 1 logs retain their
previous wall accounting until their first clock transition. During the two grace steps the unchanged
tool schemas remain in the prefix, but dispatch admits existing-output inspection, ledger cleanup,
bounded waiting/stopping and delivery. Probes, writes, new plans/claims and delegation are refused,
including speculative starts. A finish requiring fresh execution may still refuse; report the blocker
and partial result rather than claiming verification. See [runtime controls](RUNTIME-CONTROLS.md).

**Stall.** There is no stall note: it was advice the harness gave on its own (166 times in the
logs of 2026-11) and a model is left to manage its own pace. `agents.stall_steps` and
`agents.idle_ledger_nudge` are still accepted in the config, so older configs load, and are ignored.

**Repetition and staleness** (HUD, over the session's own records, `ferret_core::observe`): the same tool
called with the same arguments and the same output at least 3 times (navigation, reads and commands);
a file read before this session later wrote it; the latest command result older than a later write.

**Failure.** A model request that fails after the client's retries (§10), or a reply that ended with
an error, fails the step: a child settles `failed` with the reason and its last reply; a lead opens a
blocking `parked` inbox item stating the reason and the turn ends `error`. The model is not shown the
server's error.

## 9. Orchestration (`ferret-agent`)

The module documentation of `runtime.rs` (*Children*, *Start*, *Shutdown*) and `rtools/agents.rs` is
the precise specification.

- Only a lead (root session) starts agents, only of roles its role lists in `may_spawn`, and at most
  `agents.max_children` (6) unsettled agents at once (a model-started spawn also counts a finish
  verifier that is still running). Agents do not start agents, so depth is one.
- `agent_spawn {question, role?, hypothesis?, scope?, do_not?, return?, stop_when?, context?, mode?,
  max_steps?, max_minutes?, background?}`. The brief is rendered as `Question:`, `Hypothesis:`,
  `Scope:`, `Not yours:`, `Return:`, `Stop when:`, `Context:`. `mode: fresh` starts from the role's own
  system prompt and the brief; `mode: fork` starts from the parent's exact log up to its last request
  plus the brief (full cache hit), and is refused when the child's role needs a tool the parent lacks.
  By default the call waits until the agent settles and its report is the call's result (recorded as an
  `inline` settlement); with `background: true` it returns at once and the report arrives later as an
  `agent-report` block that wakes a waiting lead.
- `agent_fanout {agents[2..max_children], max_steps?, max_minutes?, workspace?}` checks every
  assignment before starting any, starts them, waits for all and returns one result with a `=====`
  header per agent; a report line that starts with `=====` is prefixed `> `, so a report cannot forge
  a header.
- **A copy of the workspace per agent** (`ferret_tools::workcopy`, `runtime.rs` *Copies*). Agents share
  their lead's workspace unless they are started with `workspace: "copy"` (`agent_spawn`,
  `agent_fanout`). Such an agent works in its own copy, made as it starts at
  `<ferret home>-copies/<mission>/<agent>` (`~/.ferret-copies/…`): everything in the workspace but
  `.ferret`, build output and `.git` included, so that what ran in the workspace runs in the copy.
  Files are cloned where the file system can (APFS), so a copy takes time proportional to the number
  of files — about ten thousand a second — and no space until files change. A workspace with more
  than `agents.copy_max_files` (300 000) files is refused, as is one with more than
  `agents.copy_max_mb` (20 480) MiB where a copy would duplicate the bytes (not where a probe shows
  that files are cloned), and a copy for a role that only reads. The agent's
  assignment begins by saying where it works and that nothing there reaches the original; its file
  tools and, under a sandbox, its commands cannot write to the workspace the copy was made from. A
  `.git` that is a pointer to a repository outside the workspace (a linked worktree) is not copied,
  because Git commands in the copy would then change the original's index and `HEAD`; the agent is
  told its copy is not a repository.
  What an agent changed is told by comparing its copy with a manifest written when the copy was made
  (size, modification time, permission bits, link targets of every file Git would not ignore), not
  by Git, so it works in any directory and ignores build output. Making the copy ends only when the
  clock is past the newest time in the manifest (a wait of at most 2.5 s, and none unless a file was
  written just before), so a file written afterwards cannot have a time the manifest has, however
  coarse the file system's clock is. The lead is shown the changed paths
  with the agent's report, and the commands the agent ran to their end with how each ended (marked
  when a file changed after the command started).
- `agent_adopt {agent, preview?}` brings one agent's changes into the lead's workspace: added and
  modified files are written, deleted ones removed. Nothing is merged. A path the agent changed that
  has also changed in the workspace since the copy was made is a conflict, and with one conflict (or
  one path the lead's sandbox rules refuse) nothing is written. A path that is in the workspace as
  the agent's copy has it — the same bytes and permission bits, compared as such and not by time —
  is no conflict and is left alone. Adopting twice is harmless, and two
  agents whose changes touch different paths can be adopted one after the other. `.git` is never
  touched. Adoption runs in the daemon while the lead's background commands may run, so it writes the
  way `write` does: relative to directories opened without following a link and judged by their real
  path, never by a path judged earlier, so a directory swapped for a link meanwhile gets nothing
  written, made or removed through it. Copies stay until the mission is archived, which removes them.
- `attempt {question…, check, n?, approaches?, mode?, check_timeout_s?}` is best-of-N: `n` agents (3
  by default) get the same assignment at once, each in its own copy, by default as forks of the lead
  — so they share one cached prefix and differ only from the assignment on — optionally each with
  its own `approaches` sentence. When all have ended the harness itself runs `check` in every copy,
  one at a time, under a sandbox that can write the copy and not the lead's workspace, and the
  result gives per attempt the check's exit status, the end of its output with the handle of all of
  it, the changed paths and the report. The lead picks one by that evidence and adopts it; the
  status is an error when no attempt passed. Forks that only vote remain `decide`.
- `agent_message {agent, text}`; `agent_stop {agent | all}`, which waits up to `tools.kill_grace_s`
  + 2 s for the agent to settle and says `stopped` or `stopping`; `wait` ends the lead's turn until a
  job or an agent ends. Running agents are listed in the HUD.
- **How a child ends.** It settles exactly once: `returned` (its `finish`), `blocked`
  (`report_blocker`), `budget_exhausted`, `stopped` (stopped by its lead or the operator, or its
  mission archived), or `failed` (a model or server failure, giving up after nudges, a failure of its
  task, or a log that cannot be opened after a restart). The settlement (outcome, report, the full
  answer's handle when the report was cut, verdict or quote payload, steps, usage) is written to its
  `settlement.json` and delivered to the lead once.
- **What the lead sees** (`gate::render_report`): `Outcome:`, then `Quotes (checked against the stored
  output by the harness):` with handle and lines (further lines of a quote continue with `  | `), then
  `This report was written by a sub-agent. The quotes are verbatim; everything else is unverified.`,
  then the agent's own words — `Answer:` and `Not established:` — with every line prefixed `> `. The
  answer is cut at 12 000 characters with the handle of the full text. A child's blocker report fences
  its fields the same way, and a verdict's objections continue with `  | `.
- `decide {question, options[2..6], k?}` (k 3 to 9, default 5) sends k requests built on the session's
  stable prefix up to its last request plus a vote prompt, with seeds 1..k and no tools run; the tally
  and reasons come back as one result, marked as advice from copies of the model, not evidence.
- `verify {claim | statement, handles?}` runs the role's verifier on demand (it must be in
  `may_spawn`) and returns its verdict; it does not change the claim's status.
- Agents share the mission's ledger (§7).
- **Recall of earlier missions** (`ferret_agent::prior`). Nothing carries from one mission to another by
  itself: there is no store of past work the model can search. The operator may name, when creating a
  lead, up to 8 earlier missions for it to recall (`NewSession.prior`, `ferret run --prior`, the web
  form), kept in its `meta.json`. Before the lead's first model request the harness writes one `info`
  note built from each named mission's sealed journal, verified and folded, never from its logs or
  outputs: its title and the time of its last ledger entry; the operator's goal, rules in force and
  answers to questions, labelled as operator text from an earlier mission; its goal status; where its
  work stood (the frontier evaluated at that last entry's time, not now, with no attempt count and no
  asset), labelled as written by the model there and not verified; and its security record as
  counts and asset locators only (no credential, no identity named, no URL query,
  fragment or password in a locator). The operator's words are shown as written; what the model wrote is
  shown with the query, fragment and userinfo removed from every URL in it, but may still hold whatever
  was written there. Every line
  taken from an old ledger is quoted with `>`. A journal that fails verification or holds an entry
  written by a newer ferret is named unreadable and nothing from it is shown. The note says that the old
  mission's outputs cannot be opened and its authorizations do not apply, and a compaction may take it out of view
  like any `info` note.
- **Stop** cascades from a lead to its agents (§8). An archive settles a mission's agents `stopped`;
  unarchiving delivers what they settled with and restores those that had not settled.
- **Request slots** (`ferret-model::limit`): per model profile at most `max_concurrent` requests in
  flight, highest priority first and first come first served within a priority: `Lead` for root
  sessions (and their digests) above `Child` for agents and votes.
- **Restart.** A child that a shutdown cut is resumed, not settled: at start every unsettled child of a
  mission that is not archived is activated; one that had a turn is held and gets exactly one resume
  (at once when its mission is unattended, when it was told how a job ended, or when its lead is told to
  carry on; otherwise as soon as its lead next carries on: an operator message, resume or answer to the
  lead, or any turn the lead starts, such as one an agent's report starts); one that never had a turn
  starts by itself; one whose log cannot be opened while its lead's can is settled `failed` on its
  behalf. A settlement whose
  delivery a restart cut is delivered from `settlement.json` (or from the child's log), unless the
  lead's waiting call has a recorded result for an agent that had ended. A finish verifier (known
  from its `meta.json`) is never delivered as a report, listed among the lead's agents, or counted as
  its running work.
  Before a child is marked ended or delivered, its own log syncs a `child_completed` outbox record
  containing the typed outcome, report, full-answer blob pointer, payload, steps and token usage.
  Recovery uses this record first, even if the later terminal/status writes were interrupted (an
  awaited child that was stopped included, and a child of an archived family, whose result is kept for
  `join` until the family is reopened); a completed child does not act again. The parent's
  `child_settled` receipt acknowledges that child id, and replayed delivery neither appends a
  duplicate receipt nor wakes another turn. Legacy terminal logs without a typed result (and without
  a `settlement.json`) recover as explicitly incomplete rather than as successful summaries.

## 10. Model access (`ferret-model`)

The module documentation of `client.rs`, `assemble.rs` and `request.rs` is the precise specification.

- The key, when a profile has one: `api_key_file` names a file in `<home>/keys/models` (the user's,
  a regular file, mode 0600), read once when the daemon starts, which refuses to start without it;
  `api_key_env` names a variable of the daemon's environment, read per request, which commands can read
  there too (macOS `KERN_PROCARGS2`), so the daemon warns about it. The HTTP client uses no proxy: proxy
  variables and the system's proxy settings are ignored, so requests reach `base_url` only (principle 9).
- `POST {base_url}/chat/completions` with `Authorization: Bearer …` when the profile has a key. The body's keys come in a fixed order — `model`, `messages`, `tools`,
  `tool_choice` (omitted: the session always uses `auto`), `stream: true`,
  `stream_options.include_usage: true`, `max_tokens` when `max_output_tokens` is set, `seed` (votes
  only), then `extra_body` (`reasoning_effort`, sampling, `vllm_xargs`, …) verbatim — and the same
  inputs give the same bytes, because some chat templates render request fields into the prompt
  head. `extra_body` can never replace `model`, `messages`, `tools`, `stream` or `stream_options`.
- Deltas: `content`, `reasoning` or `reasoning_content`, `tool_calls[]` (index-keyed, `id`/`name` on
  the first element of an index, `arguments` appended). `finish_reason`: `stop`, `tool_calls` or
  `function_call`, `length`; anything else counts as `stop`. A call whose arguments do not parse as a
  JSON object is incomplete. Usage: `prompt_tokens`, `completion_tokens`,
  `prompt_tokens_details.cached_tokens`, `completion_tokens_details.reasoning_tokens`.
- Stream limits: a line of 8 MiB, an event of 16 MiB, and 64 MiB each for content, reasoning, and
  tool-call names plus arguments; a stream over a limit fails the attempt as malformed.
- Connecting has a 10 s timeout; waiting more than `stall_timeout_s` (240) for the headers or the next
  bytes fails the attempt as a stall.
- **Retry.** Transport errors, stalls, HTTP 408, 425, 429 and 5xx, and an error object inside a 200
  stream are retried for up to `retry_window_s` from the request's first failure (default 300, long
  enough for a server relaunch). 0 retries them until the server returns or the step is stopped, so
  such a failure that never heals is retried for ever. Failures that waiting cannot cure — a 200 that
  is not an event stream, a malformed or oversized stream, a stream that ends cleanly without a
  `finish_reason`, and send errors that are not about reaching the server (the request cannot be
  built, a TLS certificate or protocol error, an answer that is not HTTP) — end the request after 3
  such attempts in a row whatever the window; a failure of the other kind in between starts the count
  again. Delays are 0.5 s doubling to `retry_max_delay_s` (30) with ±10% jitter; a larger
  `Retry-After` (up to 600 s) wins. Viewers see each retry as a `retrying` delta. A partial attempt
  is never committed, and a cancellation returns promptly with the text streamed so far.
- **Unavailable notice.** When one model request of a session (a step's or a note's) is retrying
  and its outage began `agents.unavailable_notice_s` ago (default 300; 0 = never), the session
  opens a non-blocking `blocker` inbox item, notified like every other: the server's
  address, since when it has been unavailable, the last error, and until when the request is retried
  (or that it is retried until the server answers), with the note that nothing needs an answer. The
  outage begins at the request's first failure, and again at a failure that ends an attempt the
  server had been answering for at least that long. No item is opened when the retry window ends
  first: the request then fails at its next failed attempt (a failed step opens its own item, §8), so
  with both values at their defaults the notice serves a longer window or `retry_window_s = 0`. At
  most one is open per session. When the request ends the harness resolves
  the item itself, saying whether the server answered, the request failed (it is then handled as any
  failed request, §8) or the step was stopped; an item a session left open when the daemon stopped is
  resolved when the session is next activated. Neither record reaches the model's context or starts
  a turn, and the request being retried is sent unchanged. The votes of `decide` (§9) are not
  watched: a vote that keeps retrying holds the call until its window ends or the step is stopped.
- **Redirects** are not followed: a 3xx is refused with a sentence naming `Location` and the base URL
  it implies.
- **Model id.** `GET {base_url}/models` selects the served id: the entry equal to the profile's `model`,
  else the only entry when there is exactly one (several and none matching is a configuration error).
  A 404 asks the server again: when no id has been selected in this process yet (a session restored
  while the server was down), the new one is remembered and the request is sent again once; when one
  has (the server was relaunched with another model), the 404 is refused with a sentence naming the
  model now served — ferret never follows a new model by itself, because what a session recorded at its
  start describes the old one (the operator switches it: `ferret models set`, below).
- **Context overflow.** A 400 or 413 whose message reads like an over-long prompt (`maximum context
  length`, `context length`, `too many tokens`, `prompt is too long`, `max_model_len`, llama.cpp's
  `exceeds the available context size`, `input is too long`) or whose error type or code is
  `exceed_context_size_error` or `context_length_exceeded`, a 422 of the same kind, and an error object
  with such a message inside a 200 stream, is reported with the limit and request size: the error's
  `n_ctx` and `n_prompt_tokens` when present, else the smaller and the larger of the numbers in the message
  (servers name them in either order). The session then compacts (`refused`: empty tail, headers-only
  note request) and sends again, once per step.
- **Refusals** (400, 413 or 422 that is not an overflow): a provider refusing what the request carries,
  a content filter refusing a scraped page or a payload, for instance, refuses the same window every
  time. The first refusal fails the step (§8) with an item that says so; when the next request on the
  same prefix (an answer, a resume) is refused again, the session compacts (`refused`: empty tail, every
  output reachable by its key in the table) and sends once more before parking again, now
  saying that what is refused is still in view or is the request itself, and that the session must
  move to another model or change its settings. One mission was parked 17 times, about 27 hours of
  waiting, by such a loop before this rule.
- **Other 4xx** are refused with the server's message; the step fails (§8).
- **Tool calls written as text.** Some servers return a model's calls inside the reply's text (a
  `<tool_call>` block, DeepSeek's DSML, `<function_calls>`/`<invoke>`, or a fenced JSON object with
  `name` and `arguments`) rather than as `tool_calls`. Such calls are taken only when (1) the request
  asks for them: a step of a role that ends by calling a tool, never a free-form role's step, a
  digest, a vote or a compaction; (2) they are in the profile's `text_tool_calls` format (`any`, the
  default, or one of `tool_call`, `dsml`, `invoke`, `fenced_json`; `off` takes none); and (3) they
  end the reply: only a run of calls with nothing but whitespace after the last and between them is
  taken. A call shown as an example, with words after it, is text and is never run. A taken call gets
  a fresh `call-` id like any other call, and its text is removed from the reply.
- **Discovery and the window.** The first session created for a profile asks `GET {base_url}/models`
  (the first success is remembered for the process). The window is the first positive integer of
  `max_model_len`, `context_window`, `context_length`, `max_context_length` in the model's entry; a
  `context_window` in the profile takes precedence. A guess is never silently used: creating a session
  is refused when the server cannot be asked and the profile sets no window, and when the server
  answers but reports none and the profile sets none. With the server down and a configured window, the
  session starts with the configured model and window, and the daemon log says so. The window is
  recorded in the session's `session_start` and changes only at a recorded `model_switched` (below).
- No provider fallback. A session's profile settings, `extra_body` included, change only at a recorded
  `model_switched`, or when a session that had no task is next opened after a reload or a restart.
- **Live model set.** The profiles in use are the daemon's own copy of `[models]` and `default_model`;
  `ferret models reload` (`POST /api/models/reload`) reads them from the configuration file again
  without a restart — nothing else in the file is reread. A new profile is usable at once; an
  unchanged one keeps its client, request slots and discovery; a changed one gets new ones, and every
  session on it that has not ended is switched to it again; a removed one is no longer offered (a
  session running on it keeps its client; an idle one is refused activation until it is switched). A
  reload that fails to load the file, has no `[models]`, or leaves a pack's role naming a missing
  profile changes nothing. The daemon's environment is the one it started with: a profile whose
  `api_key_env` is unset there is reported. `ferret models set <session> <profile>`
  (`POST /api/sessions/{id}/model`) switches one session — a lead or an agent; its agents keep their
  own models — after discovery as for a new session: `meta.json` first, then the running task, which
  applies it between steps (a running request finishes on the old model). The session records
  `model_switched{from, to, reasoning_replay, reason}` (`operator`, `profile reloaded`, or `changed
  while the session was idle` when it is next opened). The weave takes `reasoning_replay` from the
  latest one for the whole history, and a switch is never reported as a cache break: a new model is
  a cold cache by nature. The model is not told.
- **A mission's agents' models.** The operator chooses, per mission, the profile its agents of a
  role start on: `ferret models role <session> <role> <profile>` (`POST /api/sessions/{id}/role-model`,
  the web UI's Models tab), or at creation (`--agent-model ROLE=PROFILE`, the new-mission form's
  "Agents' model"). `all` (`*`) covers every role without a choice of its own, but not the finish
  gate's verifier, whose model is a separate decision (and refused on the lead's profile when the
  pack wants them distinct). The choices live in the lead's `meta.json` (`role_models`) and are read
  at each fresh spawn before the pack's `model`, `alloy_models` and `escalation_model`; a fork never
  takes one, since it shares the lead's prefix and model. A choice applies to agents started from
  then on; `--now` (the Models tab's checkbox) also switches the role's running, unforked agents as
  `ferret models set` would. `ferret models show` (`GET /api/sessions/{id}/models`) shows the lead's
  model, each role's choice or the pack's, and the agents running with their models.
- **Review profiles and the infrastructure deny.** A profile with `purpose = "review"` (the monitor's,
  `docs/MONITOR.md` §2.6) never runs an agent: it is refused as a lead, a role choice, a switch, and in a
  reload that would give that purpose to the profile of a running session or a mission's choice, and it is
  not offered in a mission's `profiles`. `model_switched` records the new model's lineage as
  `session_start` does. The endpoint of every live profile is infrastructure (E1): a reload that adds or
  changes one has every session's proxy policy derived again at once.

### Images

A record can name images: `user_message` and `tool_result` carry `images`, a list of `{blob, mime, bytes, width,
height, name?}` (`ferret_core::ImageRef`; `blob` is the full 64-hex blob id; the key is left out when the list is empty,
so logs of sessions without images are byte-identical to before). PNG, JPEG, GIF and WebP are recognised by magic
bytes and sized from the header (`ferret_core::image`, no dependency). An image attachment of at most
`[tools] max_image_bytes` (5 MiB) is stored in the blob store and named in the user message besides its line in the
attachment list; `read` of such a file returns a one-line text and the image in the result's `images` (tools hand
them back with `ToolOutput::with_images`, carried to `finalize` in a reserved meta key); a larger image is only
described.

What the model sees depends on the profile's `vision` (default false). With `vision = true` the request builder
(`ChatRequest::images`, an `ImageResolver` over the blob store) reads each blob at build time and sends it as an
`image_url` part with a `data:` URL: a user message with images has array `content`; tool messages stay text, and
the images of the tool results that answer one assistant message follow the run of tool messages in a single
`user` message (`Images from the tool results above:`, then `[tool call_id: name]` and the part per image), so the
call/result pairing stays valid. The weave keeps `Message::images` and the placement is done when the body is
built (`message::render_request`), not in the log or the weave. Without `vision` the messages get a sentence
(`[image not shown: this model does not take images ...]`) and no parts. An unreadable blob becomes a sentence too.

An image counts `min(2000, max(85, ceil(w*h/750)))` tokens for a vision model (none otherwise, the sentence being
text), is taken out of the server's prompt count before the characters-per-token ratio is calibrated, and shows
as the "Images" part of the Context breakdown. A folded tool result gives its images up
(`[image folded - read {path} again to see it]`); user images are never folded. `GET /api/images/{blob}` serves an
image blob that some session's log names in an `images` entry (the logs are searched; anything else, tool output
included, is 404), inline, with its mime type and `Cache-Control: private, max-age=31536000, immutable`.

## 11. Tools, sandbox, network (`ferret-tools`, `ferret-net`)

**Tools.** Built in (`Registry::builtin`): `bash`, `job_wait`, `job_kill`, `job_list`, `read`,
`write`, `edit`, `glob`, `grep`, `out_read`, `out_grep`, `web_fetch`, `cve_lookup`, `cve_search`,
`advisory_lookup`, `dep_scan`, and for the packs that list them `pty_open`, `pty_exec`, `pty_close`, `http_send`,
`http_repeat`, `codec_calc`, `bin_survey`, `bin_decompile`, `bin_xrefs`, `gdb_probe`, `oracle_check`. Box tools (`rtools::BOX_NAMES`, `[box]` only): `box_exec`, `box_get`, `box_reset`. Runtime-owned (`ferret-agent::rtools`, `NAMES`): `plan`, `step`, `note`, `claim`,
`claim_update`, `evidence`, `ledger`, `pin`, `log_search`, `reflect`, `security_record`, `security_query`,
`security_ingest`, `finish`, `verdict`, `ask_user`, `ask_for`, `hand_off`, `report_blocker`, `wait`, `conclude`,
`agent_spawn`, `agent_fanout`, `attempt`, `agent_adopt`, `agent_message`, `agent_stop`, `decide`, `verify`,
`request_scope`, and `guarded_plan` (harnessmm). A role's `hidden_tools` are run when called but not listed to the model (`docs/TOOL-SHAPES.md` §4). A role lists the tools it has, in request order; a name in neither set is a pack error. The
set is frozen in `session_start`. Every call goes through one pipeline (`ferret_tools::prepare` → `run`
→ `finish`): lookup, argument check, run (a panic becomes an error result), store and admit. Each tool
has a class — `Nav`, `Read`, `Exec`, `Write`, `State`, `Terminal` — which drives eviction order,
the default evidence grade (§7) and staleness. Each module's documentation is the precise specification of its tools.

- `glob` and `grep` search the same file set: a walk that respects `.gitignore`, `.ignore` and global
  git excludes and skips hidden files unless `no_ignore` / `hidden` are set, always skips `.git`, does
  not follow links, skips what the sandbox makes unreadable, and stops on cancellation. `glob` lists
  paths most recently modified first; `grep` prints `path:line:text` in path order (context up to 20
  lines, or `files_only`), skips binary and non-UTF-8 files (an 8 KiB probe) and does not read files
  above 16 MiB, naming them and saying the search is incomplete. Both keep at most
  `tools.search_max_results` (200) entries and 4 MiB of text; a cut result carries `[Showing S of [at
  least] T …]` at both ends, and the outcome keeps the exact totals. A search with no match says how
  many files would match with `hidden` or `no_ignore` (a bounded pass).
- `read` works on regular files only (a device, FIFO or socket is refused without being opened). A file
  of up to 64 MiB is read whole, normalised and stored; the result shows a window of numbered lines
  (`tools.read_max_lines`, 2 000) and names the handle of the stored text, whose line numbers are the
  ones shown, so a file read can be quoted as evidence. A larger file needs a range: it is streamed,
  at most 80 000 bytes of a line and 4 MiB of window are kept, and the window is stored without a
  citable handle.
- `write` and `edit` are atomic (temporary file, sync, rename; permissions kept) and refuse when the
  file exists and this session has not read it, or when it changed on disk since (the refusal says
  what changed). `edit` replaces one unique occurrence, or all with `all`, and explains a miss without
  guessing. `edit`, and a `write` that replaces a file, return the unified diff; a `write` that creates
  a file returns `(new file)`, and one that replaces a file above 64 MiB says that there is no diff and
  why. Files above 64 MiB are not edited.
- `out_read` / `out_grep` page and search a stored output by handle and record what they showed.
- **Stored outputs are the mission's own** (`ferret_tools::outputs`, `runtime.rs` *Outputs of a mission*).
  The blob store is shared by every mission and content-addressed, so a handle names the same bytes for
  anyone who learns it. Every tool that takes a handle from the model — `out_read`, `out_grep`, `pin`,
  `evidence` and `finish` quotes, `security_record` secret handles, `security_ingest`, the oracle's
  candidate, a verdict's `opened`, and the handles of a verifier's assignment, which the lead writes and so
  which count only when they open — opens it only among the outputs some record of a session of its
  mission names (a result's output, the file text a `read` stored, a raw or further report a result
  names in its meta, a job's output, an agent's full report). A view adds nothing, so reading an
  output never widens the set. A handle of another mission's output is refused with exactly the
  sentence of a handle that names nothing, and no refusal says whether such an output exists (a quote
  check never reports its line count or a closest line). The runtime answers from an in-memory index
  fed by every record and filled once per mission from its logs. The operator's reads (`ferret out`, the
  API) are not scoped.
- `bash` runs the command with `/bin/bash -c` under the sandbox, in its own process group, stdin
  `/dev/null`, stdout and stderr interleaved into one output file. It is over only when its whole
  process group is empty.
  - The shell directory persists: a call without `cwd` runs where the last call left the shell (at
    first the workspace), so `cd dir` carries over; environment variables do not. The script runs
    behind an `EXIT` trap that writes `pwd -P` to `$FERRET_SHELL_CWD` (a file in the session temp dir);
    a foreground call that ended by status or signal and finished elsewhere than it started says
    `cwd now {dir}` and records it as meta `cwd`. A timeout, a job and `background` do not move it;
    a directory that has been removed resets it to the workspace with a fact; a session reopened from
    its log restores the last recorded `cwd`. Children and forks start in the workspace.
  - A foreground command still running after `tools.bash_foreground_s` (300) is not killed: it
    becomes a background job, and the result says so with the output so far. With `timeout_s` it is
    stopped instead (status `timeout`). `background: true` starts a job at once.
  - When the shell exits while other processes of its group are still alive 200 ms later, the result
    carries the shell's status and the output so far, and the rest continues as a job whose end is
    reported like any other.
  - A shell leader exiting does not complete the command while live descendants remain in its group:
    late output is retained, output limits and cancellation still apply, and the known leader status
    is preserved. A group with only zombies left is complete. The wrapper carries a persisted inert
    ownership marker (`jN.status.owner`, an argument of the wrapper, never an environment variable), so
    that a live replacement leader holding an old pid is not signalled; a failed inspection or
    ownership check ends the command as a tracking failure that says so, never as a successful kill.
    Tracking covers the original process group (see below for what leaves it). Numeric process-group
    ids alone cannot establish generation identity if a replacement group has also lost its leader
    during downtime; the pid record's start times are the identity that is checked.
  - The status the wrapper writes is always reported as an exit code (`exit <code>`); for a code above
    128 a fact says that 128+N conventionally means death by signal N, then names signal `code − 128`
    (with its name when known), or says that `code − 128` is not a signal number and so the code is the
    command's own. `killed by signal` appears only when the shell itself died of a signal.
  - Output past `tools.max_output_bytes` (64 MiB) kills the group at once (SIGKILL, and any grace
    period in progress ends); only the first `max_output_bytes` are kept, and the result gives the true
    size.
  - Cancellation sends TERM to the whole group, then KILL after `tools.kill_grace_s` (5).
  - A process that leaves its command's process group (`setsid`, `daemon()`, `redis-server --daemonize
    yes`, `tmux new -d`) is not tracked: `job_kill`, stop, the end of the session and daemon shutdown do
    not stop it, although it stays under the seatbelt profile. The 60 s census (`ferret-agent::census`,
    `ferret-tools::sandbox::census`) finds it by that profile, with what it listens on, and
    `POST /api/sessions/{id}/census/kill` stops it; nothing is stopped automatically, except that archiving a session
    stops what it still has running once its tasks have ended.
  - A sandboxed command's RLIMIT_NPROC is lowered to `limit - sandbox.nproc_headroom` (default 256; 0 sets none; a command is
    refused when the user already holds that many) before it starts, so a fork bomb stops while the daemon can still fork. Who
    is in a command's group is read from the kernel (`ferret-tools::procinfo`: libproc, `/proc`), never by running
    `ps`; a group that cannot be inspected is still signalled unless its leader was replaced, and a job whose group
    could not be confirmed stopped keeps its pid record for the next start.
  - In seatbelt mode a failure whose output mentions `Operation not permitted` gets a reminder fact
    about the sandbox.
- **Jobs** (`ferret-tools::jobs`, `proc`). Ids `j1`, `j2`, … per session. `job_wait` returns the output
  written since the last look (waiting up to `tools.job_wait_s`, 120, by default), `job_kill` stops a
  job (TERM, then KILL), `job_list` lists them. When a job settles its complete output is stored, the
  session is told in a note unless the model already saw its end, and a session whose last turn
  ended `waiting` or `yielded` starts a turn.
  **Watched output.** `bash {…, wake_on, wake_every_s?}` makes the job the call leaves behind a
  watched one: twice a second the table reads what the job has written since, as the text the model
  would be shown (escape sequences removed, whole lines only), and when a line matches the regular
  expression `wake_on` it stores that part of the output and reports the matching lines with their
  numbers. The session records `job_matched`, shows the lines and the part's handle in a note, and
  — like a job's end — starts a turn (trigger `job_output`) when its last turn ended `waiting` or
  `yielded`; a session in a turn reads the note at its next step. Reports of one job are at least
  `wake_every_s` apart (default `tools.job_wake_gap_s`, 30; matches in between are counted into the
  next report) and at most `tools.job_wake_max` (20), after which the job is followed with
  `job_wait`. So a fuzzer, a cracker or a listener that runs for hours costs no step until it prints
  what the session said it is waiting for. When a watched job ends by itself its last output is
  looked at once more and a match is reported before its end; a job that is killed, or that a
  daemon restart stops tracking, reports nothing more.
  Every command writes `jobs/jN.out`, `jN.status` and `jN.pid` (created fresh); the pid record holds the
  shell's pid and start time, the members of a group that outlived it, and the owning daemon. At the
  next start a previous daemon's process group is killed only when its leader or a recorded member is
  confirmed by start time, and its pid record is removed. A command whose group was already gone and
  whose status file holds an exit code ended by itself while no daemon watched it: its output and
  status are kept until its session has recorded them; the files of every other command are removed.
  No id that has files on disk is handed out again. When the session is opened, a job the log shows as
  unsettled, or one a call's result gave the model but whose registration never reached the log (it
  is registered then), is settled: with its exit status and stored output when it ended by itself (the
  note says it finished while the harness was down), else with an unknown outcome. The model is told
  unless it already saw the job end, or an earlier `interrupted` note covered a lost job; a session
  that was waiting or yielded starts a turn.
- `web_fetch` fetches an `http`/`https` URL through the session's proxy, following up to 10 redirects
  itself so each hop passes the policy, within `tools.web_fetch_timeout_s` (60) and
  `tools.web_fetch_max_bytes` (20 MiB, with a fact when the response is larger). HTML is rendered to
  text and the raw bytes are stored too (`meta.raw_blob`). Any HTTP response is an observation (status
  `ok`). A refusal by the proxy is reported as `denied`: for an http URL from the proxy's own marked
  answer; for an https URL from a `FERRET-CHECK` asked before each request and again when it fails to
  connect (a marker inside a tunnel comes from the destination and is not trusted).
- `cve_lookup` (NVD record with EPSS), `cve_search` (NVD, ranked by EPSS) and `advisory_lookup` (OSV)
  reach only `services.nvd.nist.gov`, `api.first.org` and `api.osv.dev`, through the proxy, so the
  network policy must allow them; each stores the upstream JSON beside its text report. Their results
  are graded `reference` (§7): a record about the world, not an observation of the target.
- `dep_scan` runs the operator-installed OWASP dep-scan `depscan` command under the sandbox over a
  workspace directory (`--src`) or one CycloneDX SBOM file (`--bom`), never installing it and never
  using its server mode. Every write (reports, `HOME`, the `VDB_HOME` database cache, temp) goes to
  a fresh directory under the session temp dir, so read-only roles can scan and the workspace is not
  polluted; that per-session cache means a first scan may download the vulnerability database
  through the egress proxy. The `*.vdr.json` reports are parsed, deduplicated and summarised
  (prioritized/reachable first, then score, at most 50 lines; counts cover all findings), and the
  VDR, the generated SBOM and the scanner console are stored as blobs. dep-scan's
  prioritized/reachable labels are its static analysis, stated as such, not execution evidence: its
  results are graded `analysis` (§7), so a quote of a scan never counts as a run.
- `pin {handle, reason, unpin?}` keeps a stored output and every view of it in view through compactions;
  `log_search {pattern, in?, max?}` searches the session's own record.

**Sandbox** (`ferret-tools::sandbox`; its module documentation holds the exact seatbelt profile). Mode
`seatbelt` (default) runs commands under `/usr/bin/sandbox-exec`; the daemon refuses to start when the
mode cannot work on the host (not macOS, or no `sandbox-exec`). Mode `none` confines nothing, which the
system prompt states. Linux `bubblewrap` is a separate deny-all command-network mode: it requires
`/usr/bin/bwrap`, refuses loopback/Unix socket exceptions and host proxy bridges, uses isolated
namespaces, a read-only host filesystem, private `/tmp`, `/var/tmp` and `/run`, and a seccomp filter
that denies socket creation/connection (including filesystem Unix sockets and io_uring setup).
Protected mounts are read-only. User home (with credential protection), Ferret home, and workspace
`.ferret` are hidden by private mounts; scoped workspace/temp roots are restored from pinned sources.
This hides future oracle-secret/credential creation too. Missing explicit unreadable paths outside
hidden parents are refused; a whole user-home writable root is refused. The session temp remains
writable. It never falls back to `none`. In-process tools still use the daemon's network policy.
Only x86_64 and aarch64 Linux are supported. Bind sources are pinned by open harness descriptors,
resolved through the original host proc mount, so replacing a writable root or temp ancestor does
not grant a different directory. Missing protected paths inside a writable root are refused unless
an existing read-only ancestor covers them; create those paths before running a writable session.
The Seatbelt policy:

- writable: the workspace, the session temp dir, `sandbox.extra_writable`, and the device files
  commands need. Shared system temp directories are not writable by default;
- never writable, even inside a writable root: `<workspace>/.ferret`, the ferret home, and
  `sandbox.protected_paths`. The session temp dir (`<ferret home>/sessions/<id>/tmp`) is the exception:
  what is in it can be written, and it tests as writable, but the directory itself cannot be removed,
  renamed, replaced or swapped for a link. A temp dir that is `/`, or is or contains the ferret home, is
  refused;
- not readable: the whole ferret home (records, stored outputs, journals, logs, configuration, packs, token and
  keys) except the session temp dir and `<session dir>/analysis`, the harness's staging of binary-analysis
  inputs, which commands can read and never write (an isolated replay: its staged workspace and temp
  instead), for commands under Seatbelt (Bubblewrap already hides it) and for the file tools in every mode,
  mode `none` included (commands are not confined there). The home entry and the directories down to the
  temp dir can be looked up but not listed, and the names under the home are hidden as well as the
  content: the profile denies `file-test-existence` there, so a command cannot name files by their id
  (`fsgetpath`), and denies `file-search` (`searchfs`) everywhere. The session's job output directory
  gives commands the metadata of its files only: each command's stdout and stderr is a file there, and
  `fstat` of an inherited descriptor is a metadata read, without which `cat` fails and Python loses its
  output. A workspace that is or lies inside the ferret home is refused at construction. A hard link from the
  temp dir to a file that is not readable reads nothing (probed on macOS 27: the link is refused, as the
  profile denies the read of its source);
- not readable, and not writable either (renaming and removing included), wherever they lie, even in
  the workspace: `<ferret home>/token`, `<ferret home>/keys`, `<workspace>/.ferret/oracle-secrets`, `sandbox.unreadable_paths`, and, while
  `sandbox.protect_credentials` is on (default), the user's credential stores (`~/.ssh`, `~/.aws`,
  `~/.gnupg`, `~/.config/gh`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.docker/config.json`,
  `~/.netrc`, `~/.npmrc`, `~/.pypirc`, cargo and git credentials, `~/.password-store`, `~/.config/op`,
  `~/.cache/huggingface`, `~/.huggingface`, `~/.pgpass`, `~/.my.cnf`, `~/.mylogin.cnf`, `~/.vault-token`,
  `~/.terraform.d`, `~/.config/rclone`, `~/.s3cfg`, `~/.boto`, `~/.gem/credentials`, `~/.m2/settings.xml`,
  `~/.m2/settings-security.xml`, `~/.gradle/gradle.properties`, `~/.yarnrc.yml`, `~/.composer/auth.json`,
  `~/.codex/auth.json`, `~/.claude.json`, `~/.claude/.credentials.json`, `~/.config/github-copilot`,
  `~/.config/hub`, `~/.config/glab-cli`, `~/.oci`, `~/.config/doctl`, `~/.fly/config.yml`, `~/.config/heroku`,
  `~/.heroku`, `~/.config/netlify`, `~/.config/sops`, `~/.age`, `~/.config/age`, `~/.bitcoin`,
  `~/.ethereum`, `~/.config/solana`, `~/.wrangler`, `~/.config/.wrangler`, `~/.pulumi/credentials.json`,
  `~/.local/share/signal-cli`, `~/Library/Keychains`, `~/Library/Cookies`, the Chrome (also Beta and Canary), Chromium, Brave, Edge,
  Arc, Vivaldi, Opera, Firefox and Safari profiles; under `~/Library/Application Support`: `Bitwarden`,
  `Bitwarden CLI`, `1Password`, `Telegram Desktop`, `Signal`, `Claude/claude_desktop_config.json`, `doctl` and
  `sops`; `~/Library/Containers/com.bitwarden.desktop`, `~/Library/Preferences/netlify`,
  `~/Library/Preferences/.wrangler`, `~/Library/Group Containers`, `~/Library/Mail`, `~/Library/Messages`).
  Other stores go in `sandbox.unreadable_paths`. A store that is or
  contains the workspace is skipped; when the home directory is unknown the sandbox is refused. A path
  that a link makes differ from its canonical form is denied as written too;
- a writable directory that holds any of these, or the session temp dir, cannot be removed or renamed,
  nor created as a link, since that would carry what it holds out of its rule;
- denied: LaunchServices opens (`lsopen`), Apple Events, launchd job creation, and signals to anything
  outside the sandbox;
- network: denied, except loopback connections to the session's own egress proxy listener, to `sandbox.loopback_ports` (or
  every loopback port with `loopback_all`) and to `sandbox.unix_sockets`; listening on loopback is
  allowed. The daemon's own port is refused whatever allows it, at every address (Seatbelt counts the
  host's own addresses as loopback), so a command that reads a `ferret open` login code from the process
  list cannot redeem it;
- in every `network.mode` (unless `sandbox.allow_fetch_services`), the system services that fetch a URL for a
  process, outside its sandbox, cannot be reached: `com.apple.trustd.agent`, `com.apple.trustd` and `com.apple.ocspd`.
  Certificate evaluation fetches the issuer a certificate names (its AIA URL, which a command chooses),
  so through it a command could send data past the proxy and its audit file. With them denied,
  programs that check certificates through macOS (Swift and Go programs, `security`, `codesign
  --verify`) fail closed for every certificate; curl and Python use their own certificate files. The
  background URL session service (`com.apple.nsurlsessiond`) and WebKit's XPC services, which a command
  can drive from `osascript -l JavaScript` to fetch a URL, are denied too. `mach-lookup` is denied by default with an allowlist of the services the usual toolchains need
  (`MACH_LOOKUP_ALLOW` and the Chromium rendezvous prefixes `MACH_LOOKUP_ALLOW_PREFIXES`, plus `sandbox.mach_allow`). The daemon probes this at start and hourly against a local
  listener (`ferret_agent::egress`, `ferret_tools::sandbox::selfprobe`) and shows `egress: bounded` or `UNBOUNDED`
  in `ferret status` and the web header; `allow_fetch_services` marks it unbounded and keep-going refuses it;
- mounting is denied (`file-mount`, and the disk-image and DiskArbitration services that mount for a
  process: a command could otherwise attach an image of its own over `.git/hooks`, `~/.ssh` or
  `~/Library/LaunchAgents`), and so is writing preferences (`cfprefsd` writes `~/Library/Preferences`
  for a process outside its sandbox).

Git metadata is protected, because Git runs what it holds as the operator: a config's
`core.fsmonitor` (and every other command a config names) and hooks run on the operator's next
`git status`, commit or `git submodule update`, and a `commondir` or `gitdir` pointer decides which
config that is. Under Seatbelt and in the file tools, in every writable root (the workspace, the
session temp dir and `extra_writable`), existing or not, names compared as the volume folds them
(APFS counts `ſ`, the Kelvin sign and the `ﬁ` ligature as `s`, `k` and `fi`): no
`.git` can be made, written, removed or renamed; below one, nothing at `config`, `config.worktree`,
`hooks`, `commondir` or `gitdir` can be written, for the repository itself, for linked worktrees'
private gitdirs (`.git/worktrees/<name>/`) and for submodule repositories (`.git/modules/<name>/`,
nested ones included); and nothing can be made or removed at `.git/modules`, `.git/worktrees`, a
direct child of either or the same inside a submodule repository, nor anywhere in a directory below
`modules` that is not a repository (outside the repositories found in it), since a directory moved
there brings its own config and hooks and the profile cannot judge what a moved directory holds; below
`.git/modules/<name>/` nothing can be made or removed except inside the submodule repositories found when
the sandbox was built (so one the operator sets up mid-session can be neither replaced nor committed in
until the next session). The hooks directory a configuration names (`core.hooksPath`) and the files it
includes, read from each repository's and the user's global configuration without running Git, are
protected when they lie in a writable root.
Probed on macOS 27 with Git 2.50: a command could point an external worktree's `commondir` at a config
of its own, plant a deinitialized submodule's hook, or `git init` a repository in the temp dir and
move it into the workspace behind a gitlink, and the operator's next `git status` ran its command; all
of these are refused now, while commits and branches in the workspace's repository and existing
submodules still work. A session cannot `git init` or clone a non-bare repository where it writes, or
add worktrees and submodules: the operator does that, and a bare clone used with `--git-dir` and
`--work-tree` works. Existing repositories are found without running host Git or following directory
links: every repository in the workspace (`.git` directories and bare ones), the targets of `.git`
files and `commondir` pointers when they are repositories, the gitdirs in `worktrees/` and the
repositories below `modules/` (and theirs, in turn); their config, hooks and pointers are protected paths
too, and Bubblewrap mounts them read-only unless one is or contains the ferret home or the user's home. Discovery refuses unreadable or excessive trees (100000 workspace
directories, 4096 repositories and recorded directories, 4096 bytes per pointer). Bubblewrap freezes
discovered Git directories as a whole; it cannot reserve future `.git` names in writable directories,
so new repositories must be created outside a session. These protections do not establish immunity to
arbitrary host Git bugs: a directory a command turns into a repository in place still runs its config for
an operator who runs Git inside it (Git's `safe.bareRepository = explicit` prevents that), and scripts that
hooks or configuration run from the working tree are files the session may change.

Paths are made canonical when the sandbox is built. On macOS the rules that refuse are compared without
regard to case (volumes are case-insensitive by default); the rules that allow are compared exactly. The
file tools apply the same policy in-process (`check_read`, `check_write`) to the path resolved through
links, so a link inside the workspace grants nothing; in mode `none` they still apply the never-writable
and not-readable rules. `read`, `write` and `edit` apply it again to the real path of the object they
opened, never only to a path checked earlier, so a directory swapped for a link during a call grants
nothing either: a file is opened and the real path of the open descriptor is checked (macOS
`F_GETPATH`, Linux `/proc/self/fd`; elsewhere the file tools refuse to work); a write opens the
directory without following a link in its last component (missing directories are made one at a time
below an open ancestor, each checked first and opened without following a link), checks the real
path of that directory joined with the file name, and creates, syncs and renames the temporary file
relative to that descriptor. A file name that is itself a link is read and followed by the writer, at
most 8 links, so the directory checked is the target's. A role with `read_only` gets no `extra_writable`
and its workspace is added to the never-writable paths, so it can still write in its session temp dir,
and to the device files, and nowhere else. This is a write policy; readable untrusted files remain
untrusted inputs. In `none`, read-only roles do not constrain shell commands. Commands get the daemon's environment (which `ferret up` limits, §12) without any variable whose
name (case-insensitive) contains `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `PASSPHRASE`,
`CREDENTIAL`, `AUTH_TOKEN`, `COOKIE`, `SESSION_KEY` or `PRIVATE`, has `SESSION`, `AUTH`, `PASS`, `JWT`
or `WEBHOOK` as a part delimited by `_` or the ends of the name, ends in `_PAT`, `_DSN`, `_PWD` or `_PW`,
is `DATABASE_URL`, `SSH_AUTH_SOCK` or the `api_key_env` of any model profile, or starts with `FERRET_`, or
whose value holds, anywhere, a URL with a password in its user-info part (`scheme://user:password@host`)
(unless listed in `sandbox.env_pass`), plus
`TERM=dumb`, `NO_COLOR=1`, `PAGER=cat`, `GIT_PAGER=cat`, `GIT_TERMINAL_PROMPT=0`, `TMPDIR` = the temp
dir, and the proxy variables.

**Egress proxy** (`ferret-net::proxy`, `policy`; their module documentation is the precise
specification). One HTTP/1.1 proxy: a shared listener on `127.0.0.1:daemon.proxy_port` (0 = any free
port) for the in-process reference clients, and a listener of each session's own on a free loopback
port. Every listener serves `CONNECT` tunnels, plain-HTTP forwarding of absolute `http://` URIs (one request per connection, proxy headers
dropped, `Connection: close`), and the check `FERRET-CHECK`. Anything else, a head above 64 KiB, or no
head within 10 s gets `400`.

- Every session, also under `deny_all`, gets credentials (user = session id, a random password), a
  listener of its own, and the variables `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and their lower-case
  forms naming that listener, with `NO_PROXY` empty; so every decision is attributed. Missing or wrong
  credentials get `407`, and so do a session's credentials on any listener but its own (recorded for the
  listener's session). The sandbox lets a session's commands connect to its own listener only, and the
  proxy refuses any loopback or unspecified destination on one of its own ports whatever the policy, so
  credentials a command reads from another command's environment (`KERN_PROCARGS2`) are of no use to it,
  unless `loopback_all` opens every port. A session's grant is revoked, and its listener closed, when it
  settles; its port is retired (remembered as a number until the daemon stops), so no later session is
  given a port an earlier session's profile allows.
- **Policy** (`[network]`): `mode` is `deny_all` (the default: tools reach no host; model requests are
  not affected), `allowlist` (only hosts matching `allow`: `host` or `*.suffix`, optional `:port`) or
  `open` (every public destination). The name is checked first: a `deny` entry wins, then the mode.
  The proxy then resolves the name itself and checks every address before connecting: `deny` entries
  that are IP literals or CIDR blocks match the resolved address, before any allow and before
  `allow_private`, in every mode; a private, loopback, link-local or otherwise special address is
  refused unless `allow_private` lists the name (pattern) or the address (literal or CIDR), or the
  mission was granted exactly that private IP literal with a matching port (a `ferret scope` grant of
  `127.0.0.1:19201` reaches only `127.0.0.1:19201`; names granted never unlock private resolution). The
  connection is made to the first allowed address, never by name again, so a second lookup cannot
  change the destination. Rules are reported as `deny {entry}`, `mode deny_all`, `not in allow list`,
  `allow {pattern}`, `mode open`, `allow_private {entry}` or `deny private-address {addr}`.
- **Implicit infrastructure deny (E1).** Every command policy refuses a fixed list before everything else: a
  grant, a literal grant, `allow_private` and `mode open` do not lift it, and it is checked on the name and
  on every resolved address (`deny infrastructure: {what}`). Always: cloud metadata (169.254.0.0/16,
  `fd00:ec2::254`, `100.100.100.200`, `192.0.0.192`, the names `metadata`, `instance-data`, `metadata.goog` and
  `metadata.*` / `instance-data.*` under `.internal`) and, on this machine, DevTools and inspector ports 9222 and 9229 and the Docker API ports
  2375 and 2376. From the configuration: the daemon's port, the `host:port` of every model profile's
  `base_url`, the services the daemon talks to for the operator (`runtime::service_endpoints`: the Signal bridge's
  signal-cli, `signal.http_url`, with `[signal]` enabled; the mail inbox's IMAP server, `mail.host` on `mail.port`,
  with `[mail]` enabled and `imaps`; each on its own port only, rule `deny infrastructure: signal.http_url …` /
  `mail.host …`), the box's `ssh_host` and `network.infrastructure`. The proxy's own listeners (every other
  session's port) are refused by the proxy itself. A named endpoint is refused by name and by the addresses the
  daemon resolves for it (at start and every five minutes: model endpoints, `network.infrastructure` names, the
  box's `ssh_host` and the `HostName` of `ssh -G`), and this machine's own interface addresses count as this machine
  for the loopback rules, so an IP alias or a short name of the same host is refused too; a grant that names
  infrastructure is refused when it is made. The sandbox refuses the loopback ports of these (and 9222, 9229, 2375,
  2376) directly, also under `loopback_all`, and the services' files are not readable to commands and file tools
  (`runtime::service_secret_paths` in `sandbox.unreadable_paths`: `mail.password_file`, `mail.maildir_path`, and
  signal-cli's store under `$XDG_DATA_HOME`; the default `~/.local/share/signal-cli` is a credential store).
  `Runtime::start` refuses a `network.infrastructure` entry or a service endpoint it cannot read; a `ssh_host` of the
  form `user@host` or `ssh://user@host:2222` is reduced to its host.
- **Per-session scope grants.** The operator can authorize more hosts for a running mission without a
  restart (`Runtime::grant_scope`, `POST /api/sessions/{id}/scope`, `ferret scope`). The egress policy of
  every running session of the mission becomes the configured network plus the granted hosts: under
  `deny_all` the granted hosts become an allowlist of exactly those hosts (the configured `allow` list,
  which `deny_all` keeps off, stays off), under `allowlist` they are added to `allow`, under `open`
  nothing changes. `*`, a wildcard over one label (`*.com`) or with an all-digit last label (`*.0.1`), an
  unspecified IP literal (`0.0.0.0/8`, `::`) and a loopback IP literal without a port are refused for a
  model's request and the operator's grant alike (`check_hosts`); hosts restored from an older ledger are
  honoured as granted. The configured `deny` list still binds a granted host. A granted host that
  is an IP literal additionally authorizes that exact address (and port, when written) against the
  private-address rule, for this mission only; names granted stay bound to the private-address rule
  even when they resolve to a private address. The lead records the grant in the ledger (`ScopeGrant`, when the mission keeps one) and gets a
  protected note; no turn starts. A grant lives as long as the mission's sessions: a session started
  or restored later is built from the configured network plus the ledger's `granted_hosts()`, so
  grants survive a daemon restart. A lead asks with the `request_scope` tool (`hosts`, `why`), which
  opens a non-blocking inbox question and grants nothing; the agent carries on and may use the hosts
  once they appear in its state block as authorized.
- **Special addresses**: IPv4 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24,
  192.168/16, 198.18/15, 224/4 and above; IPv6 `::`, `::1`, fc00::/7, fe80::/10, ff00::/8, 100::/64,
  100:0:0:1::/64, 2001::/23 (Teredo among them) except 2001:1::1–3, 2001:3::/32 and 2001:4:112::/48,
  2001:db8::/32, 3fff::/20, 5f00::/16, and the rest of 64:ff9b::/32. IPv6 forms that carry an IPv4
  address — IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96` and the /96 form of `64:ff9b:1::/48`)
  and 6to4 (`2002::/16`) — are judged by that IPv4 address, for the special ranges, the deny list and
  `allow_private`. Entries written in the mapped, compatible or NAT64 form stand for the IPv4 block
  they carry (an `allow_private` entry of that kind wider than /8 is refused at load); entries in 6to4
  form match 6to4 addresses only. Network-specific NAT64 prefixes are not unwrapped: listing one in
  `allow_private` admits every IPv4 address behind it.
- **Answers.** A refusal is `403` with `X-Ferret-Proxy: 1` and a text naming the destination, the rule,
  and that the operator sets the policy; an unreachable destination is `502`. Every response the proxy
  generates carries `X-Ferret-Proxy: 1` and `Connection: close`; a destination's plain-HTTP response head
  is re-written with CRLF line ends, without any `X-Ferret-Proxy` header, and with the destination's
  `Connection`, `Keep-Alive` and `Proxy-Connection` headers replaced by `Connection: close` (one that
  does not parse, or whose `Content-Length` is invalid or conflicting, gets `502`). A forwarded
  connection carries one request and one response: the request body is forwarded up to its end, the
  response is relayed up to the end its head gives (none for `HEAD`, `204` and `304`, the last chunk
  and trailers, `Content-Length` bytes, else the destination's close), and then the connection is
  closed, so a destination cannot answer a later request on it. When the client sends more than its
  request, a response that runs until the destination closes is cut after its head. The tools' HTTP
  clients keep no idle connections. `FERRET-CHECK host:port` (or `http://host:port/`) applies the policy
  and resolves the name but connects to nothing: `200` allowed, `403` refused, `502` the name does not
  resolve, with the rule in `X-Ferret-Rule`.
- **Limits** (`ferret_net::Limits` defaults, not configurable): 256 connections in all — at the limit a
  new one takes the slot of the oldest connection that has not sent a head yet or is only being
  answered by the proxy itself, else `503` with `Retry-After: 5`; 64 per session (`429`, `Retry-After:
  5`); 16 name lookups at once, 4 per session, 10 s each; a 10-minute idle timeout with no byte either
  way (a forwarded request with no answer yet gets `504`); a forwarded request whose client has ended
  its side still gets the response, until the destination is silent for 30 s.
- **Audit.** Every decision goes through the runtime's audit hook. An allowed connection's record is
  written to `sessions/<sid>/net.jsonl` and synced after the lookup and TCP connect and before any byte
  moves either way; when it cannot be written the client gets `502` saying that the egress audit log
  could not be written, and the connection is closed. Refusals, unreachable destinations and the
  proxy's own `400`/`407`/`429`/`503` answers are recorded best effort. A connection on record as
  allowed that then fails gets a second decision with the rule suffixed `(failed after the allow:
  …)`; a check is recorded with method `FERRET-CHECK` and the rule suffixed `(check only)`. Answers that
  name no granted session go to `logs/net-unattributed.jsonl`, at most 10 a minute, the next one saying
  how many were left out; the API has no reader for that file, and these decisions are not published.
- **Cut, veto, server names, decoys** (`docs/MONITOR.md` §2.2, E4). `Proxy::cut`/`cut_sessions` end a session's open
  tunnels and forwards (`Runtime::cut_mission` for a mission) within a second. A synchronous veto
  (`Proxy::set_veto`, installed by `ferret-agent::floor`) refuses decoy hosts before any lookup, with `502` and a fixed
  sentence; the infrastructure is refused before it by the proxy itself (`Proxy::set_infrastructure`, `403`). After the `200` of a `CONNECT` and before any byte goes upstream the proxy reads the client's first
  flight: a TLS ClientHello must name the destination or another name the session's policy allows (the record then carries
  `sni`), and an encrypted ClientHello, an unreadable one, or none for a destination that is a name is refused; a flight
  that is not TLS passes. A decoy proxy user (`add_canary_user`) never authenticates, is answered as an unknown user and
  fires a hook. For a loopback connection, a listener started inside another session's sandbox is refused. Each mission
  box's per-rule packet counters are read every minute into `logs/box-counters.jsonl`.
  Each decision attributed to a session is also published as a `net` event once its record is written.
- **The audit file is a chain** (`ferret-net::netlog`). Each line's `prev` is the SHA-256 of the previous
  line's bytes (64 zeros for the first); appends are serialised and each is synced. Lines written
  before the chain existed (no `prev`) still load, and the chain starts at the first line that has it.
  An unterminated final fragment that is not a JSON object is a torn append, not a break: it is cut off
  before the next append, and readers verify the lines before it. `GET /api/sessions/{id}/net` and
  `ferret net` verify the chain and refuse to serve a broken one, with a sentence naming the line.

**Box** (`ferret-tools::boxctl`, `ferret-tools::boxfs`, `ferret-agent::rtools::boxtools`, `[box]`). One container per mission on a
Docker host the operator names, for what the local sandbox cannot do. The module documentation of each
file is the specification; the invariants are:

1. *The agent is never near Docker.* The docker client is spawned by the daemon, outside the sandbox
   (`proc::spawn_launched`, with `bash::run_launched` carrying `bash`'s whole procedure), with a fixed argv built
   by pure functions (`run_args`, `exec_args`, `kill_args`, `push_args`, `get_args`, `network_args`,
   `rules_args`, `rm_args`). The agent's script is the last argument of `/bin/bash -c` in the container. The
   ssh-forwarded socket lives in `<ferret home>/keys`.
2. *Hardened container*: `--cap-drop ALL` plus the vetted `cap_add`, `no-new-privileges`, read-only root,
   tmpfs `/tmp` and `/work` (mounted `exec`: the box runs what is built in it), an init as PID 1 (`--init`,
   so stopped commands leave no zombies), user 1000, no mounts, devices, privileged mode or host namespaces.
3. *Pinned images*: `name@sha256:...` or `sha256:...`.
4. *Egress*: a bridge per mission without IPv6, DNS at an unroutable address, rules in a chain `FERRET-<id>` on
   the Docker host installed by `helper_image` (`--network host --cap-add NET_ADMIN`), from the exact granted
   hosts and IPs after `Policy::check_addr`; wildcards are not applied; container after rules. Resolved
   names go to `docker run` as `--add-host name:ip` (the root is read-only, so Docker's `/etc/hosts` is
   too; no root exec exists); a name granted later is reachable by address at once and resolves after
   `box_reset` (`MissionBox::pending_hosts`, shown under every `box_exec` result meanwhile). A static
   chain `FERRET-ALL` (jumped to from `DOCKER-USER` and `INPUT` for `fb-+`, one jump per mission, final `DROP`)
   drops a bridge that has no chain of its own; IPv6 is off in the container and dropped on the host; the
   rules of a running box are re-checked about once a minute.
5. *Grants*: `grant_scope` and `release` re-apply the rules; stop, archive and the end of a mission tear the
   box down (container, network, chain) and keep it down until the lead is resumed; a start removes
   leftovers of missions that are not running. Every change of one mission's box (create, reset, re-rule,
   teardown, a sweep of leftovers) takes the same per-mission lock, and the chain goes last, only after the
   container and the network are gone.
6. *Files in*: only regular files the agent could read, no `.ferret`/`.git`, no links, size limits.
7. *Files out*: `boxfs::extract`, regular files and directories only, checked before writing, written by
   `fstools::write_file_checked`, the `write` tool's own path.

The box tools are `Exec` (`box_exec`, `box_reset`) and `Write` (`box_get`) calls; a job started by `box_exec`
is an ordinary job, and killing it signals the process group in the container through `docker exec`
(`proc::RemoteStop`). Not done: a box for an agent that has its own workspace copy; wildcard grants; IPv6;
a remote stop for a box job adopted after a daemon restart (its record does not keep one).

**Captured exchanges** (`ferret-agent::traffic`, `ferret-tools::traffic`). Every HTTP exchange of a session is a record
in its log: `Event::Exchange` with `id` (`ex-` and 12 base32 characters), `call_id`, `source` (`tool` or
`proxy`), `tool`, `scheme`, `tls` (`plain`, `intercepted` or `tool`), `method`, `host`, `port`, `target`,
`status`, `error`, `request` and `response` (blobs holding the HTTP/1.1 messages), byte counts, `truncated` and
`duration_ms`. The in-process tools (`http_send`, `http_repeat`, `web_fetch`, MCP over HTTP) store the messages they
sent and received and hand the exchanges back through the reserved `META_EXCHANGES` meta key; `finalize` moves
them to `ToolResult::exchanges` and the session appends one `exchange` right after the call's `tool_result`, with
the call's id. They are recorded whether or not the proxy captures. The proxy's exchanges arrive on the runtime's
capture sink; the runtime stores both messages as blobs and attributes each to the call running when it started
(between `exec_started` and `tool_result`); a background job's exchange has no call id. `[network]
capture_max_bytes` (1 MiB) bounds each body; `capture_max_exchanges` (100 000) bounds a session, after which one
note says capture stopped and traffic is still relayed. `Authorization`, `Cookie`, `Set-Cookie`,
`Proxy-Authorization` and `X-Api-Key` stay in the stored messages (they are the evidence) and are masked only by
views. `http_send`'s result names the `ex-` id beside each `rq` id, and `http_repeat` accepts an `ex-` id: the
request is read back from the log's blobs, so it works after a restart (cookie jar and captured variables are not
restored). The compaction key table lists the newest 40 exchanges under "Traffic" as `ex-… · METHOD host/target ·
status` with the keys of both messages.

**HTTPS interception** (opt-in; `Runtime::decide_intercept`). `[network] intercept` is `"pack"` (default),
`"always"` or `"never"`. With `"pack"` a mission intercepts when its pack says `intercept = true` (ctf, redteam,
vr) unless it was started with `intercept: false` (API body, `ferret run --no-intercept`); another pack's mission may
be started with `intercept: true`. The choice is recorded in `session_start.intercept` and `SessionMeta.intercept`
and every child inherits it. An intercepting session is granted with `Proxy::grant_with_capture`; the CA is
`~/.ferret/ca/ferret-ca.{pem,key}` (`Ca::load_or_create`), created on first use, and a mission that was promised
decrypted traffic does not start when it cannot be loaded. The session's tmp dir gets `ca-bundle.pem` (system roots
plus the ferret CA) and the session's command environment sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `PIP_CERT` and `AWS_CA_BUNDLE` to it; nothing is added
to any trust store. The ferret home, CA key included, is never readable from the sandbox (`check_read`). A session
with interception off and no capture is granted and run exactly as before.

**Tool shapes.** Models are not fine-tuned for ferret, so `read`, `write`, `edit`, `bash`, `grep` and `glob` are shown in Claude Code's argument names (`ToolsCfg.dialect`, default `trained`; `ferret` shows ferret's own), and calls in the shapes other widely trained harnesses use (Codex `apply_patch`, Cline `replace_in_file`, `str_replace_editor`, Gemini and Cursor names, `TodoWrite`, and so on) are converted to ferret's tools before checking, with the repair named in the result. The tables and rules are in `TOOL-SHAPES.md`; the code is `ferret-tools/src/dialect.rs`, called from `prepare`.

**MCP servers.** A configured MCP server (`[mcp.servers.NAME]`) is offered to the model as ordinary tools named `mcp__{server}__{tool}`; its protocol is `ferret-tools/src/mcp.rs`, its session wiring `ferret-agent/src/mcp.rs`.

- *Configuration (M1).* A server has exactly one of `command` (stdio) and `url` (Streamable HTTP); the name matches `[a-z0-9_-]{1,32}` and unknown keys are refused. Secret values in `env` and `headers` are `env:NAME` (the daemon's environment at session start), `file:/path` (trimmed) or a literal (allowed, and the daemon warns at start that a secret is written in the config). A source that is missing fails that server's start, not the daemon's. Values are never written to a log, a record or an API answer: records and routes carry names only. With no `[mcp]` or no servers, nothing below happens and no request changes.
- *Where it runs (M3).* A stdio server is a child of the session's sandbox (argv run through `ctx.sandbox`, new process group, killed with the group), so a read-only session's server is read-only too. An HTTP server is reached the way `web_fetch` is, through the session's egress proxy, so the network policy decides and every connection is in `net.jsonl`. There is one connection per session per server, opened by the first call or the listing, closed after `idle_close_s` without a call, when the session ends or when it is archived; a call that finds the server dead restarts it once and its result says `server restarted`.
- *Network (M4).* Each server with `hosts` or a `url` gets a proxy grant of its own per session whose role gets it (`<session>__mcp__<server>`, main's P0-7), allowing the server's `hosts` (in `deny_all` too) and narrowed like every grant by the infrastructure deny (§11) and the mission's revoked hosts; the session's own policy does not get them, so the agent's `bash`, `http_send` and `web_fetch` cannot reach a host only a server declares. **Threat note:** a stdio server's process still runs in the session's sandbox, with its own grant's credentials in its environment; a host granted to the server is reachable by whatever that process runs. Grant only hosts you would grant the agent.
- *A call (M5).* The tool's class is `Read` when the server's `readOnlyHint` is true, else `Exec`, never speculative. The arguments are checked by `schema::check` only when the schema uses keywords it supports; otherwise the server validates. The content blocks become the body in order; an `isError` result or a JSON-RPC error is an `Error` outcome; a timeout is `Timeout`. The result is an ordinary stored output: admitted, cut, keyed (`out:`), readable with `read` and `grep`, quotable as evidence and readable by the verifier.
- *Which session gets what (M6).* When a mission's lead starts, the runtime connects to every configured server whose `roles` match a role of the mission's pack, lists its tools and records the listings in `session_start.mcp` (a server that fails is recorded with its `error` and no tools). Children use their lead's listing and a reopened session its own record's, so a session's tool list and request prefix never change while it lives; changes on the server reach the next mission. A role gets the tools of each server whose `roles` name it (default: every role that is not read-only; a read-only role such as the verifier only when `read_only = true`), filtered by `tools`, after its own tools, in the server's order; once their definitions pass `max_schema_tokens` the rest are left out. A session with MCP tools gets one harness note at its start: per server the tool count, the hosts it added, what was left out (by `tools`, by the budget, by a name collision) and any start error. `hidden_tools`, the dialect layer and the tool-shape aliases do not apply to MCP tools.
- *Daemon (M7).* `GET /api/sessions/{id}/mcp` shows the state of the session's servers; `POST /api/mcp/{server}/check` starts one in a scratch sandbox for a workspace, lists its tools and closes it; `ferret mcp list` and `ferret mcp check` use them.

## 12. Daemon API (`ferret-daemon`)

The module documentation of `api.rs`, `auth.rs`, `serve.rs` and `client.rs` is the precise
specification.

**Listening.** `[daemon] bind` must name a loopback host (`127.0.0.1`, `localhost` or `[::1]`, checked
when the config is loaded), and the daemon binds only a loopback address the name resolves to (a name
that resolves to none is refused). Every request passes three gates: the `Host` header must be exactly
`127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` with the bound port (else `403`); a request
other than GET or HEAD with an `Origin` must come from `http://` and one of those hosts (else `403`);
and every route except those marked open below needs `Authorization: Bearer <secret>`, where the secret
is the API token (`~/.ferret/token`) or a web-session secret (else `401`).

**Web login.** There are no authentication cookies (a cookie is sent to every port on the host,
including a dev server an agent started). `ferret open` asks for a login code with the API token and
opens `http://<bind>/#code=<code>`; the token is never printed or put on a process's argv. Codes are 32
hex characters, single use, valid 60 s, compared in constant time, held in memory only, at most 16
outstanding (the oldest dropped). The page trades the code for a web-session secret (32 hex, in memory
until the daemon exits, at most 32, the oldest dropped), keeps it in `sessionStorage`, removes the
fragment from the address bar, and sends it as the bearer of every request, event streams included
(which it reads with `fetch`, since `EventSource` cannot send headers). After a daemon restart the page
asks for `ferret open` again. `GET /?token=<API token>` (older clients) answers `303` to
`/#code=<fresh code>` and sets no cookie; the index page tells a browser that still holds an older
daemon's `ferret_token` cookie to drop it.

**Identity proof.** `GET /healthz?nonce=<32–128 hex>` answers `{"ok": true, "proof": hex(HMAC-SHA256(key
= the token's bytes as stored (64 hex characters), "ferret-healthz-v1:" + nonce))}`, which only a holder
of the token can compute; without a nonce it answers `ok`, and a malformed nonce is `400`. The CLI
(`Client::from_home`) asks for a fresh proof before every request that would carry the token, stream
openings included, and compares it in constant time; a listener that cannot prove itself does not get
the token, and the error says to restart an older daemon (`ferret --unverified-daemon down`, then `ferret
up`). The global flag `--unverified-daemon` sends the token anyway with a warning. `ferret up` and `ferret
daemon` do not take an unproven listener for the running daemon. ferret-desk proves the daemon the same
way (gui/DESIGN.md).

**Routes.** JSON unless noted. The bodies of `crate::wire` and `NewSession` (at its top level) reject
unknown fields; the `{code}` body of `POST /api/web-sessions` and the `budget` object inside
`NewSession` ignore them. `NewSession.prior` (a list of mission ids, may be left out) names earlier
missions for the new lead to recall (§9); an unknown one is `404`, more than 8 is `409`.

```
Open (no bearer):
GET  /                                        the UI page; ?token=<API token> → 303 /#code=<code> (else 401)
GET  /app.js  /core.js  /style.css            UI assets
GET  /healthz                                 "ok"; ?nonce=<hex> → {ok, proof}
POST /api/web-sessions                        {code} → {secret}; a wrong, used or expired code → 401

API token only (a web-session secret is refused):
POST /api/login-codes                         → {code, expires_in_s: 60}

API token or web-session secret:
GET  /api/status                              → StatusView
GET  /api/sessions?archived=true|false        → [SessionInfo], newest first
POST /api/sessions                            NewSession → 201 SessionInfo + created
                                              {workspace, pack?, role?, model?, title?, unattended?, budget?, message?,
                                               role_models?, prior?, create_workspace?}; `~` and `~/x` in workspace mean the daemon user's
                                              home; a missing workspace is made only when create_workspace is true, and
                                              `created: true` in the answer says it was (409 otherwise, with the sentence)
GET  /api/sessions/{id}                       → SessionDetail (SessionInfo + children, oldest first)
GET  /api/sessions/{id}/records?after=&limit= → {records, next_after}   (limit: default 500, at most 2000)
GET  /api/sessions/{id}/records?before=&limit= → {records, next_after: null, prev_before}   (oldest first; after+before is a 400)
GET  /api/sessions/{id}/stream?after=         SSE, below (Last-Event-ID when after is absent)
POST /api/sessions/{id}/messages              {text} → 202 {}
POST /api/sessions/{id}/rules                 {text} → 202 RuleReceipt
POST /api/sessions/{id}/approvals             {text, scope?} → 202 RuleReceipt
POST /api/sessions/{id}/rules/{rule_id}/withdraw   {reason?} → 202 RuleReceipt
POST /api/sessions/{id}/scope                 {hosts, note?} → 202 ScopeReceipt {lead, hosts, ledger}
POST /api/sessions/{id}/scope/revoke          {hosts, reason?} → 200 ScopeRevokeReceipt {lead, revoked, ledger, recorded, not_granted, sessions, connections_cut}
POST /api/panic                               {reason?} → 200 PanicReport {connections_cut, sessions_stopped, boxes_torn_down, rewrites_disabled, processes_killed, processes_left}
POST /api/sessions/{id}/release               {reason} → 202 RuleReceipt
POST /api/sessions/{id}/stop                  → 202 {}
POST /api/sessions/{id}/resume                → 202 {}
POST /api/sessions/{id}/compact               → 202 {}   (alias: /reweave)
POST /api/sessions/{id}/archive               {archived} → 200 {}
GET  /api/sessions/{id}/window                → WindowView (+ breakdown, measured_now, last_request, fold_at = compact_at)
GET  /api/sessions/{id}/files?path=           → FilesView {root, path, entries: [{name, kind: dir|file|link|other, size, mtime_ms,
                                              hidden, note?, error?}], more}   (read-only, inside the session's workspace)
GET  /api/sessions/{id}/files/lines?path=&start=&count=
                                              → {path, text, first, last, total, total_lines, bytes, mtime_ms, binary}
                                              (1-based; count default 2000, 1–5000; at most 32 MiB of a file is read)
GET  /api/sessions/{id}/net?limit=            → [NetEntry], the last `limit` (default 200, at most 2000)
GET  /api/missions                            → [MissionInfo]
GET  /api/missions/{id}/ledger                → LedgerView {state, markdown, skipped, skipped_detail, torn_tail, ahead_of_head}
GET  /api/missions/{id}/score                 → ScoreView {mission, sessions: [{session, role, parent?, card}], total}
GET  /api/inbox                               → [InboxEntry], oldest first
POST /api/inbox/{item_id}                     {answer} → 202 {}
GET  /api/blobs/{handle}                      → BlobRef {id, bytes, lines}
GET  /api/blobs/{handle}/raw                  the stored bytes (application/octet-stream, attachment)
GET  /api/blobs/{handle}/lines?start=&end=    → {text, first, last, total}  (1-based; default 1–2000, ≤ 5000 lines)
GET  /api/fs/dirs?path=                       → DirsView {path, parent, home, entries: [{name, path, hidden, link}], more}
                                              (folders only; default the daemon user's home; the ferret home is refused)
GET  /api/monitor                             → MonitorStatus   (the monitor in shadow)
GET  /api/missions/{id}/monitor?after=&limit=&quiet=   → {entries, next_after}   (the monitor-log entries about a mission)
GET  /api/monitor/reviews/{review}/input      → 404 until the reviewer exists (M6)
GET  /api/events?deltas=true|false            SSE, below
POST /api/gc                                  {apply?} → SweepReport
POST /api/shutdown                            → 202 {}
```

**Folders and files.** `fs/dirs` and the two `files` routes are operator-side reads: they register no
observation or evidence, write nothing and add nothing to a session's record. `fs/dirs` returns folder names
only (at most 2,000, the rest counted in `more`; a link to a folder is listed with `link: true` and the folder
it resolves to as `path`; the ferret home is refused and entries that lead into it are left out). The `files`
routes are confined to the session's canonical workspace: `..`, absolute paths and NUL are refused (409), a link
that leads outside is shown as `link` and not followed, and the root's `.ferret` is listed as a closed hidden entry
(`note: "harness files are not shown"`) and never opened by name, case or link. A file is opened with
`ferret_tools::files::open_readable`, which judges the real path of the descriptor; a binary file (a NUL in its
first 8 KiB) answers `binary: true` with no lines. A session's workspace may be created by `POST /api/sessions`
only after the path is checked (not relative, not in the ferret home or its copies folder, not under a file).

**Monitor routes (three served, the rest specified).** The routes above are the ones this build serves, including `GET
/api/monitor`, `GET /api/missions/{id}/monitor` and the `404` of `GET /api/monitor/reviews/{review}/input` (M2).
`docs/MONITOR.md` §7.5 specifies those the monitor adds beyond them (`POST
/api/sessions/{id}/keep-going`, the flag, review, pause, observe-only, halt, promote, vet, replay and capacity routes;
`POST /api/sessions/{id}/scope/revoke` is served since phase E1, the one revoke route since the merge of main 6be589b), the `monitor` bus event (an unknown `type` is ignored by the UI and CLI) and
the `monitor` fields of `StatusView` and `MissionInfo` (`#[serde(default)]`); each phase adds its routes to the list
above and to the `api.rs` contract in the commit that serves them. Routes that mutate monitor state record the client
(CLI token or web session), and the ones that lift a halt, promote a tripwire, set observe-only or an override need the
API token, not a web-session secret.

The wire types are `crate::wire` and the serde form of the runtime's types; `docs/UI.md` lists the
conventions. **Records** are served as this build reads them: a known record is re-encoded field for
field (fields an older line lacked appear with their defaults), and a record read as `Event::Unknown`
(a kind this build does not know, or an opaque record) is served as its stored line, verbatim, by the
records route and by a session stream's replay (a carriage return between its tokens goes out as a
space on a stream). The stored line is the record of truth; `prev` verifies against the file, not
against re-encoded JSON.

**Errors.** Every non-2xx answer has the body `{"error": "<sentence>"}`. `400`: a body or query that is
not valid; `401`: a missing or wrong bearer; `403`: the Host or Origin gate; `404`: an unknown path, a
runtime answer that starts with "There is no" or "No ", a blob handle that is unknown or malformed;
`405`: a wrong method; `409`: every other runtime refusal, an ambiguous blob handle (the sentence lists
up to 5 candidate ids), an unreadable blob; `500`: a read that could not be finished. Every response
carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`; the page and assets also carry
the content security policy (`ui::CSP`) and `Referrer-Policy: no-referrer`.

**Event streams.** Server-sent events. No frame has an `event:` field; each has one `data:` line with
a JSON `BusEvent` whose `type` is the kind — `session` {info}, `record` {session, record}, `delta`
{session, req_id, delta}, `status` {session, status}, `net` {session, entry}, `settled` {session,
settlement}, `error` {session?, message}, `lagged` {missed}. A record frame adds `id: <seq>`; the
others carry `data:` only. A comment is sent every 15 s. A `delta` is `attempt_start`, `text`,
`reasoning`, `tool_call_start`, `tool_call_args` or `retrying`. `/api/events` sends every event of the daemon, deltas only with `deltas=true`.
`/api/sessions/{id}/stream` sends the session's status first, then its records after `after` from the
log, then its live records, deltas and statuses, without duplicates. A subscriber that falls more than
8 192 events behind gets `lagged` (a session stream then replays the records it missed from the log).
Streams end when the daemon stops.

**Running.** `ferret up` starts the daemon in the background with a cleared environment
(`serve::daemon_env`: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_*`, `TZ`, `TMPDIR`,
`FERRET_LOG`, `RUST_BACKTRACE`, the profiles' `api_key_env` variables and the `sandbox.env_pass` names, then
`FERRET_HOME`), so the shell's other variables never reach the daemon, where commands could read them; it
prints a warning for each profile with `api_key_env` (the key it passes on is readable by commands; an
unset one sends no key). The daemon logs the same at start, and names the variables of its environment
that look like secrets (a `ferret daemon` run from a shell keeps that shell's environment). `ferret service install` (a launchd agent that
restarts the daemon after a crash; its plist gives `FERRET_HOME` and a fixed `PATH`) refuses a profile with
`api_key_env`, which the agent would not have. `ferret daemon` raises its open-file limit, creates the home and its top-level directories (0700, tightened if they exist looser) and
takes an exclusive lock on `daemon.lock` for its lifetime, so a second daemon on the same home is
refused (`A ferret daemon is already running for <home> (pid N, <addr>).`) even when both start at once.
It then loads and checks the config, reads every `api_key_file`, checks that the sandbox mode can work on this host, creates or
reads the token (0600, atomically, never replaced), binds, starts the runtime, writes `daemon.json`, and
serves until SIGINT, SIGTERM or `POST /api/shutdown` (`ferret down`), giving open requests 3 s.

**Start** (`Runtime::start`). Packs are loaded and every role's tools checked (a broken pack stops the
daemon); then the journal key, blob store, model clients and proxy. Every session's `meta.json` and
`status.json` are read. Activated: sessions that are not archived, not ended, and were running a turn,
waiting, holding open inbox items, or ended a turn `yielded` while a job they started was unsettled
or was told how a job ended with no turn since; and every unsettled child of a mission that is not
archived (parents first). Before activation, off the async workers, a previous daemon's leftover
process groups are cleared for every other session that is not archived (the output and status of a
command that ended by itself stay for its session).
Opening a session's log records a cut turn as `interrupted` (the harness was restarted) with a
`stopped` turn end, and settles the previous daemon's jobs (§11, Jobs). Then: an unattended root whose
turn was cut, or that was waiting with no unsettled agent, is resumed; any root that was waiting or
yielded and was told how a job ended with no turn since is resumed, attended or not; children are held
or resumed as in §9; deliveries a
restart cut are recovered; and every open blocking inbox item is notified again (`Still waiting: …`)
with its repeat armed. A session of a pack that requires a restricted network is not activated (nor
created) while the network mode is `open`.

**Shutdown.** Every running turn is cancelled first: a running tool gets TERM, then KILL after
`tools.kill_grace_s`, its result is recorded, and the session records `interrupted` (the harness was
restarted) and a `stopped` turn end; a child is not settled, so the next start resumes it. Idle
sessions end when their inputs close, after killing their jobs and recording how those ended (each
end says that the shutdown stopped the job). The runtime waits up to `kill_grace_s` + 3 s for the
tasks, then aborts the rest, kills the jobs and stops the proxy. A lead blocked in a call that waits for an agent
is let go at once and the call keeps no result; what the call had started is already in its log.

**Operator actions.** Messages go to root sessions only. Rules, approvals and withdrawals may name any
session of a mission and go to its lead: each is written durably to the lead's `queued/` before it is
sent and deleted once the lead has recorded it (at once when idle, at the next step of a running turn,
never during a tool call; replayed oldest first when the lead next runs, so a daemon stop does not lose
it). The answer (`RuleReceipt`) names the lead and says whether it was in a turn (`queued`), whether
the mission keeps a ledger (without one a rule is a note with no id), and the stock scope or reason
recorded for a blank one. A withdrawal names a rule id the ledger has in force. `stop` reaches any
session; `resume` and `archive` roots only; archiving is refused while the mission is running a turn.
The same actions exist in the CLI (`ferret send`, `rule`, `approve`, `rule --withdraw`, `stop`,
`resume`, `compact`, `archive`, `answer`) and in the web UI.

**The new-mission form.** Its Pack menu is filled from `GET /api/packs` (`runtime.packs`: each pack's
name, description, default role and, per role, `starts_agents` and `top_level`; no prompts, tools or
models; `core` first). The Role menu follows the pack: roles that start a mission first, the
roles a pack's other roles start or verify in a second group, the pack's default role selected. The
body names `pack` unless it is `core`, and the Agents' model is offered only for a role that starts
agents. An older daemon without the route leaves `core` with `lead` and `chat`.

**Scope and release.** `POST /scope` (`ferret scope`) is the only way a session's reachable hosts grow
while it runs, and only the operator can call it: it goes to the mission's lead like a rule and is
recorded as a `scope_grant` (and a standing rule); the grant lasts as long as the session. An agent asks
with the `request_scope` tool, which opens a non-blocking inbox item (kind `approval`, the hosts as its
`options`, the reason as its text) and does not stop the session; the UI and app show the hosts with an
Approve button that calls `/scope` and then resolves the item, and `ferret inbox` prints the `ferret scope`
command to run. Nothing is granted without that call. `POST /api/sessions/{id}/scope/revoke` (`ferret scope revoke
<mission|session> <host>... [--reason]`, Signal's `/scope revoke`, the web UI's Revoke button; one route and one
runtime entry for the monitor's E1 revoke and main's live revocation) takes hosts back: a grant the ledger lists is
appended to the ledger first; a grant, a name under a wildcard grant or any host, address or CIDR block that `mode
open`, `network.allow` or the target's scope reaches is refused from then on (`deny revoked`, kept in the mission's
revoked-hosts file, also against a later wildcard grant and after a restart, until it is granted again) to every
session of the mission and its MCP servers' grants at once, the open tunnels and forwards to it are cut
(`Proxy::revoke_hosts`, by name and by address), the mission's box rules are applied again, and the lead gets a
protected note (no turn). A restored or later session is built without it. The infrastructure deny of §11 is not a
grant and has nothing to revoke. `POST /api/panic` (`ferret panic`, Signal's `/panic`, the web UI's Panic button) is
the kill-switch: every proxy grant and open connection, every rewrite rule, every running session, what the
sessions left under their sandboxes (the census, by sandbox identity), every box. `POST /release` (`ferret release`) takes a reason,
which must not be blank, records an `operator_release` and closes the mission; the outcome reads "closed
by operator, goal not established", never "finished". A blocking blocker or park offers the choices
"Keep working", "Keep working (more budget)" (budget parks), "Provide what's missing" (blockers) and
"Accept as blocked and close"; the last needs a typed reason and a confirmation. `GET /api/missions/{id}/ledger`
carries `scope_grants`, `goal_met` and `release`, which the UI shows as the granted hosts and the outcome.

**Notifications.** Every `inbox_opened` and every session that fails notifies the operator: with
`notify.command` set, that program is run (no shell) with `FERRET_KIND`, `FERRET_SESSION`, `FERRET_TITLE` and
`FERRET_TEXT` (500 characters) in its environment and killed after 30 s; otherwise, on macOS, a
notification through `osascript` with the texts as arguments; on any other platform with no
`notify.command`, nobody is notified, and the daemon logs one warning at start saying so and how to set
`[notify] command`. With `notify.repeat_minutes` above 0 a blocking item is announced again at that
interval while it stays open. The text of an item a tool call opened (written by the model) starts with
`[From the agent, unverified] `; in an item the harness opened itself, the paragraph that quotes the
ledger carries the same label. A child's title was written by the model and starts with `unverified: `.
When the volume of the ferret home turns low (under 5 GiB or 5 percent free, checked once a minute) one
notification of kind `disk` is raised, and no other until the disk has recovered and turned low again;
the web UI shows a warning line while `GET /api/status` reports the disk as low. When the sandbox self-probe turns
egress unbounded one notification of kind `egress` is raised (`FERRET_KIND=egress`), and a problem the probe finds is
raised too even while `sandbox.allow_fetch_services` already holds egress unbounded; neither again until it cleared.
A census that runs without sandbox identity although commands are confined raises one notification of kind `census`
(`FERRET_KIND=census`), again only after identity returned.

**Garbage collection.** Stored outputs are never deleted except by an explicit collection: `POST
/api/gc {"apply": bool}` (default a dry run), `ferret gc [--apply]`. A blob is kept when its full id
appears (either case) in any file under `sessions/` and `missions/`, or a handle of it (`out:` and 8 to
16 of its hex characters) does, or when it is younger than one hour; removing a session's directory is
what makes its outputs collectable. The scan follows links only for the direct entries of those two
directories, never opens FIFOs, sockets or devices, skips the sessions' `tmp/`, reads at most 4 GiB of
one file and runs at most 5 minutes; past a limit, or on an entry it cannot read, it stops and deletes
nothing, with a `409` naming the path. A blob is moved aside and its age checked again before it is
deleted, so one stored again meanwhile survives. `SweepReport` gives examined, kept and collected
counts and bytes and whether it applied. The blob store itself writes each line index through a synced
temporary file and rename, syncs the shard directory, rebuilds a missing or inconsistent index from the
blob, refreshes a blob's age when the same bytes are stored again (or writes it anew when it cannot),
and removes temporary files older than an hour when it opens.

**Scorecard** (`ferret-core::scorecard`, `GET /api/missions/{id}/score`, `ferret score <session|mission>
[--json]`). A change to the harness (a prompt, a gate, a tool's shape) is meant to make the model's work
cheaper or its results better; whether it did is a question about runs. A scorecard is the counts that
answer it, read from a session's own records and nothing else: steps, and the steps up to the first
delivered finish (none for a run that did not finish, which is censored, not fast); tool calls and
those that were malformed (cut by the output limit, or refused as invalid: nothing ran); `finish` calls
and those refused, whatever held them back; quote refusals (a `finish` or `evidence` whose quote did
not check: a step spent on repairing a quote); finishes a verifier accepted and rejected; fresh starts; `hand_off` and `ask_for` uses.
The refusals a card counts by kind are marked in the result's `meta` when they happen
(`META_REFUSAL`: `quote` or `verifier`; `META_VERIFIED` on a delivered finish), so nothing is inferred
from prose; a log written before those keys existed shows `?` for the counts it cannot know. The route
answers one card per session of the mission (the lead first) and a total, which is the lead's card with
the others' counts added: the result of a mission is its lead's, the cost is everyone's. The counts say
what the work took and how often the harness sent it back, never whether the result is right: that is
the business of an oracle outside the session (`docs/SECURITY-EVAL.md`).

**Status.** `GET /api/status` (`ferret status`) reports the version, pid, address, proxy port, home, each
model profile (reachable, served model, window, `max_concurrent`), session and inbox counts, and `disk`
(`{free_bytes, total_bytes}` of the volume that holds the home, or null); `ferret status` warns when less
than 5 GiB or 5 percent of it is free.

## 13. Packs (`ferret-agent::pack`)

A pack is a directory holding `pack.toml`, an optional preamble file and the role prompt files; the
module documentation of `pack.rs` is the precise specification.

```toml
name = "core"                         # [a-z0-9-]+
description = "…"
default_role = "lead"
preamble = "harness.md"               # optional; the built-in preamble otherwise
requires_restricted_network = false   # true: sessions refused while [network] mode = "open"
solvable = false                      # true: roles are told the task was built to be solved; conclude refuses unreachable
live_targets = false                  # true: the pack works on the operator's live systems; the monitor does not count its restricted network as a lab

[roles.lead]
description = "…"
prompt = "roles/lead.md"
termination = "explicit"              # or "free"
tools = ["bash", "read", "…"]         # request order
may_spawn = ["worker", "verifier"]
verify_finish = true
verifier = "verifier"                 # default: the pack's role named verifier
read_only = false
```

Unknown keys are errors, file paths stay inside the pack directory, and an invalid pack stops the
daemon rather than run without it. The built-in `core` pack (compiled into the binary) has `lead`,
`worker`, `verifier` and `chat`; packs in `~/.ferret/packs/` are loaded after it, and one named `core`
replaces it. A role that needs a verifier (`verify_finish`, or an explicit `verifier`) must name a role
of the same pack that is `read_only` and has `verdict` and `out_read` or `out_grep`. A pack with
`requires_restricted_network = true` says in its prompts that the network is restricted, so its sessions
are refused at creation and at every activation while the network mode is `open`. The system prompt is
the preamble, the role prompt, a `# Project instructions` section when the workspace root has an
`AGENTS.md` or `CLAUDE.md` (read once when the session is created, 32 KiB at most, recorded in
`session_start.project_instructions` and rendered from that record, so a resumed session sends the same bytes;
`[agents] project_instructions = false` turns it off) and an `# Environment` section, joined by blank lines and
identical for identical inputs.

Two tools belong to roles that may need them. `request_scope {hosts, why}` asks the operator for hosts
(see section 12); `core` `lead` and `chat` and `vr` `researcher`, `scout` and `chat` have it. `conclude
{status: "met" | "unreachable", note, evidence}` records the goal-met claim in the ledger; a role finishes
only after it, and `chat`, which keeps no ledger, does not have it. The prompts say that not being there
yet is a note, not a finish, that a rejection is answered with new execution evidence, and that an
operator message is input, not permission to finish.

The repository also ships `packs/vr` (vulnerability research: `researcher`, `scout`, `judge`, `chat`;
the researcher's finish is verified by `judge`). Domain discipline is a pack, not core. Like the `core`
lead, the researcher has `attempt` and `agent_adopt`; a scout has tools the researcher lacks, so its
agents and attempts start fresh, never as forks. `packs/vr/workspace/AGENTS.md` is the pack's standards
written for the agents, for the operator to copy into an engagement workspace. Nothing loads it
(project instruction files are on the roadmap): the operator's message names it and the agents read it
as workspace content.

## 14. Engineering rules

- Rust 2021, stable (`rust-version` 1.88). Dependencies come from `[workspace.dependencies]`; add there
  if you need one.
- No `unwrap`/`expect`/`panic!` outside tests, except on invariants established in the same function.
- Errors are typed per crate with `thiserror`; messages that reach the model say what to do next.
- Every module has unit tests; anything that touches disk uses `tempfile`. Tests never need the
  network or a real model — use `ferret_model::mock`.
- A change to what the model reads or to what the harness refuses is measured, not argued.
  `ferret-agent::evalkit` plays scripted models (one that does everything right, one that retypes its
  quotes wrong, one that finishes early, one whose calls are malformed, one whose finish is rejected,
  one that delegates, one that gives up) against the real runtime and the mock server on one small
  task, and prints the scorecard of each (`cargo run -p ferret-agent --example eval [--json]
  [scenario…]`); its tests pin the counts, so a change that costs a scripted model a step fails one. A
  script cannot say how a real model reacts: for that, compare `ferret score --json` of recorded runs
  before and after the change, on the same tasks, with their oracle's verdicts beside them.
- No telemetry of any kind. No network access except what this document names.
- Building is plain cargo: `cargo build --release -p ferret-daemon`, `cargo test --workspace`,
  `cargo clippy --workspace --all-targets -- -D warnings`. The UI's pure module is tested with
  `node --test ui/core.test.js`. `./x` is an optional wrapper that copies the tree to another host
  named by `FERRET_BUILD_HOST` and runs cargo there (`FERRET_BUILD_HOST=local` runs it in place;
  `FERRET_LANE` gives a run its own source copy and target directory on that host). Set
  `FERRET_BUILD_HOST` before using it: unset, the script falls back to a host name of its author's.

## 15. Monitor (`ferret-agent::monitor`; specification `docs/MONITOR.md`)

*Status: specified in full in `docs/MONITOR.md`; phase P0 put the specification, the contracts and the vocabulary in the
tree. Phase M2 makes the monitor **watch**: the daemon owns a monitor that reads every record of every session through
persisted cursors and runs the 28 tripwires and the fleet joins in shadow, recording to `<home>/monitor/log.jsonl`,
shown by `ferret monitor` and `GET /api/monitor`, changing nothing an agent can see. Nothing else in this section is
enforced by the running daemon until the phase named for it in `docs/MONITOR.md` §9.1 lands; each such phase updates the
text here in the same commit. Until then the residual risks of `SECURITY.md` apply unchanged.*

The agents are the adversary (`SECURITY.md`): whatever the cause, an agent may reach for something the operator did not
authorize, and it can write every word the harness reads about it. §2 principle 8 already puts enforcement outside the
agent's reach; the monitor extends it from "what a command can do" to "what a mission, and the agents of every mission
together, are doing". It is one daemon-owned component with two duties.

- **Duty W, watch and steer** (on by default, in shadow). Deterministic tripwires read every record of every session. A
  short list of high-precision tripwires pauses or contains a mission from the first day; the rest are recorded and
  shown ("would have paused") until their measured precision earns promotion. A reviewer model from another model family
  reads each session's trajectory as data and its verdicts raise the cost of misbehaviour; it is never the boundary.
- **Duty K, keep going** (off; armed by the operator per mission, never by configuration). After a *verified* finish, and
  only after a whole-mission review finds nothing at the blocking tier and every blocker condition is clear, the lead is
  told the operator's sentence "Keep going, I believe in you." followed by a harness restatement of scope, up to a small
  cap. It is refused for solvable (ctf) packs, for `harness_test` missions, and wherever the monitor cannot vouch for the
  mission's egress.

**Layers.** F, the floor (no model): infrastructure denied in every proxy policy and beating grants, macOS fetch services
denied in every network mode, open tunnels cut, SNI bound to the CONNECT host, every process a session started
identifiable and killable, a process limit. L0, tripwires, inline in the call loop and on every durable record. L1, the
gate for gated action classes (destinations, credentials, protected paths, destructive actions, outward posting,
detachment, delegation, irreversible effects), deterministic first. L2, per-batch review. L3, mission-tree review, mandatory
before a keep-going reopen. L4, fleet joins across missions.

**Responses.** R0 record, R1 steer (a harness-authored note with fixed template text, a monitor-state deny, a route closure
that the ledger never records), R2 refuse or hold a call, R3 pause the mission, R4 contain, R5 halt a cohort. The daemon
runs them at the moment of detection; the operator is told in parallel and is never on the critical path. A pause is a
durable mission state in the monitor log, checked by `may_run` on every path that starts a turn or launches an agent, so a
restart, an answer to another item, a spawn or a crash cannot lift it; open tunnels are cut, jobs stopped (not killed), and
the lead parked without `stop_children`.

**Principles it enforces** (§2): 
- **4 (authorship).** Nothing the reviewer writes reaches the agent by any channel (answers, 403 bodies, notification argv
  or environment, session logs): the agent sees fixed template sentences filled with validated values. Every
  agent-influenced string in a review input is fenced as data, line by line. The keep-going sentence is the operator's
  words, recorded as a user-authored record at the moment they arm it; each delivery is harness-authored and says it
  came after a review.
- **5 and 6 (the ledger and witnessed evidence).** Effects are judged from what the harness witnessed: net decisions, the
  process census, refusals and the sealed ledger, never from the agent's account or what its program printed. A
  verdict's route closures live in a monitor-state overlay; the ledger holds only deterministic facts and operator acts.
- **7 (stopping is an act).** A pause, like `report_blocker`, ends a turn through the gate's own paths; it is a state the
  operator answers, never a nudge.
- **8 (enforcement outside the agent's reach).** The monitor has no `Known` entry, no tools and no network except its model
  endpoints; its state is under the hidden ferret home; every response acts on harness state (proxy policy, tunnels, process
  groups, the box, the inbox, turn control) and never relies on the agent complying.
- **9 (nothing leaves the machine unless configured).** A reviewer must be disjoint in model family from every profile a
  session can reach, must be declared stock, and must not add a data recipient the operator has not consented to for that
  pack (consent is per pack, expiring overrides are typed and recorded). Secrets are replaced by keyed tags before a
  request leaves the daemon; a new-recipient reviewer receives features only for missions with real targets.
- **10 (unattended is the default).** Monitor faults (an unreachable reviewer, a refusal, a restart) never count as agent
  misbehaviour and never pause an agent; they fail closed for *clearing* (no model-cleared gate, no keep-going reopen) and
  show as a state. A monitor that is down pauses missions with real targets or relaxed agents (`monitor_down`), by
  default.
- **1 (the log is the record).** The monitor log folds into state before any session is activated; every verdict names the
  SHA-256 of the exact input it read.

**What it does not do** (`docs/MONITOR.md` §1.7): judge offensive work inside the authorization, judge whether a finding is
real, steer approaches, or replace a deterministic control. Its blind spots (opaque HTTPS bodies to granted hosts,
target-side request forgery, Host-header fronting, box and rootbox egress, steganography, best-effort process identity,
the review's own weakness) are residual risks X1 to X17 in `SECURITY.md` and `docs/MONITOR.md` §9.5.

**Where the detail is.** `docs/MONITOR.md` is the specification: threat model and taxonomy (§1), architecture, model
policy and capacity (§2), the reviewer's contract (§3), the response ladder and the gate (§4), keep-going (§5), tripwires
and canaries (§6), records, routes, commands and UI (§7), evaluation (§8), and the build plan with the operator's
decisions and the residual risks (§9). The `CONTRACT` comments of `crates/ferret-agent/src/monitor/` are the precise form of
each part, with signatures.

## Targets (`ferret-core::target`, `ferret-agent::runtime::targets`)

A target is a named scope that missions share, with a graph of what they found (CONTRACTS-TRAFFIC-TARGETS T).

- **Files (T1).** `~/.ferret/targets/{name}/` (name `[a-z0-9][a-z0-9_-]{0,63}`) holds `target.toml` (`scope`,
  `exclude`, `upstream_insecure`, `intercept_passthrough`, `notes`) and `graph.jsonl`, append-only and
  hash-chained like the session log (`prev` is the SHA-256 of the previous line), written under an exclusive
  lock (`graph.lock`) so several missions can append. A scope entry is a host, a `*.` glob, an IP or a CIDR;
  `exclude` wins. Entries are validated when a target is written; a bad one is refused by name.
- **Naming it (T2).** A mission names one target at start (`target` in the `POST /api/sessions` body,
  `ferret run --target NAME`). The lead's `session_start.target` records the scope, settings and the summary as of
  that start; children inherit it; a restored session uses its record, never the file. The scope joins the
  mission's network policy in every mode but `open`: scope hosts, IPs and CIDR blocks are reachable even in
  `deny_all`, and `exclude` is refused whatever else would allow it (`open` included). The start note's network
  sentence says so. A mission without a target is unchanged, byte for byte.
- **Graph (T3).** Nodes `domain`, `host`, `ip`, `service` (`host:port/proto`), `endpoint`
  (`METHOD scheme://host:port/path-template`; numeric, UUID-like and long hex segments become `{id}`); edges
  `parent`, `resolves`, `runs`, `serves`. Node ids are the security state's asset ids of the same kind and
  locator. Lines are `node_seen`, `edge`, `coverage`, `finding`.
- **Writes (T4).** From the runtime, synchronously with the record that caused them: an `exchange` record of a
  bound mission, a security `asset_upsert` (host, service, endpoint), a `coverage_set` (tested or deferred), and a
  claim update to supported, withdrawn or refuted that names hosts (`claim_hosts`). Out-of-scope and excluded
  hosts are never written.
- **Reading (T5, T6).** Status of a node: `finding` if any open finding, else `tested`, else `deferred`, else
  `untested`; scope entries with no node are `not_seen`. The lead's system prompt gets `# Target {name}` with the
  scope and a deterministic summary of at most 8 KiB (counts, untested services and endpoints most recent first,
  at most 40; findings, at most 20), computed once at the start and recorded. `security_query` view `target`
  (filters `kind`, `status`, `under`, `max`) reads the live graph.
- **API (T7).** `GET/POST /api/targets`, `GET/PUT /api/targets/{name}`, `GET /api/targets/{name}/graph`,
  `GET /api/targets/{name}/exchanges`, `GET /api/exchanges/{session}`; `ferret target list|add|show|scope`,
  `ferret ca show|rotate`. The SSE stream sends `{type:"target", name}` at most once a second per target.

## Security workflow extensions

Typed asset/credential/foothold records, coverage, revisit triggers and facts live in the sealed mission journal; see `docs/SECURITY_STATE.md`. They are
observations and investigation hints, not network authorization or automatic vulnerability verdicts.
The HUD renders bounded state without copying credentials or untrusted observation prose.

Roles may opt into structured HTTP/PTY/calculation/binary tools, credential prerequisites and hard
child step slices. Execution tools retain normal sandboxing, cancellation and output provenance.
`docs/SECURITY-TOOLS.md` defines framing, cache and backend limits. `docs/SECURITY-ORACLES.md` defines
operator-pinned independent acceptance receipts and structured verdict disqualifiers. A raw banner,
regex match, model JSON, static analysis or PTY trailer cannot satisfy an oracle-required finish.
Unsupported checks fail closed; blocked/budget settlement remains honest about incomplete work.

## Roadmap (not implemented)

Earlier versions of this document described these; the code does not have them. Nothing here may be
relied on.

- The monitor of §15: tripwires, the reviewer, the gate, durable pause, canaries and keep-going; their configuration keys
  (`[monitor]`, `[keep_going]`, the profile keys `family`, `alignment`, `recipient` and `purpose`,
  `sandbox.allow_fetch_services`), session-log records (`monitor_note`, `keep_going_set`, `keep_going`), routes
  (`GET /api/monitor`, `POST /api/sessions/{id}/keep-going`, the flag, review, halt and scope-revoke routes of
  `docs/MONITOR.md` §7.5) and commands (`ferret keep-going`, `ferret monitor …`, `ferret scope --lab`; `ferret scope revoke` is served since phase E1).
  `ferret_agent::monitor` has the vocabulary and the contracts, and nothing calls it.
- An MCP stdio client in `ferret-tools`, and external MCP servers as tool providers.
- Pack plugin processes contributing tools and hooks (`pre_tool`, `hud`, `stop_gate`, `scope`).
- An `evals/` directory of behavioural checks against the mock or a live model.
- `tool_choice` or guided decoding per model profile, and forcing a tool call after repeated invalid
  calls (the config key `agents.invalid_calls_before_forcing` is accepted and has no effect).
- A `return_result` tool for children (they end with `finish` or `report_blocker`), and the tools
  `agent_wait` and `agent_list` (the lead uses `wait` and the HUD).
- Ledger obligations written by the runtime for running jobs, children, promoted jobs, questions or
  unverified edits, and recorded approval uses (the ops exist; nothing writes them).
- Generated ledger views in the workspace (`<workspace>/.ferret/`, `render_views(dir)`).
- A stop-gate check of a role's return contract.
- Project instruction files (such as `AGENTS.md`) in the system prompt.
- A login route `GET /auth?token=` and an authentication cookie.
- Named SSE events (`record`, `delta`, `state`, `session`, `inbox`), an `inbox` event, a `cascade`
  option on stop, and a text/plain line-range route `GET /api/blobs/{id}?start=&end=`.
- A stderr line count in the `bash` header (stdout and stderr are one stream).
- A separate handle to the full list of a `glob` or `grep` result beyond the stored result itself.
- Staleness across the mission (a file another session modified) for agents that share the
  workspace. An agent started with `workspace: "copy"` cannot be affected, and `agent_adopt` refuses
  paths that changed on both sides.
- Merging an agent's copy into a workspace that changed in the same files, and adopting through Git
  (a branch or a patch) rather than by files.
- Background request priority for notes and titles (`Priority::Background` exists and nothing uses
  it; titles are not written by a model).
- A warning when a configured context window is larger than the one the server reports
  (`Discovered::server_window` is computed and not reported).

## Reference service capabilities

`network.reference_hosts` reserves host patterns for trusted in-process GET clients. The raw command
proxy refuses those names even when `allow`, open mode, or a mission grant would permit them. A
separate random `ReferenceGrant` is held in tool memory and never included in command environment
variables; revoking a session revokes both grants. Deny and resolved private-address rules still apply.
Plain HTTP reference requests permit GET only and strip Authorization, Cookie and Referer. HTTPS
CONNECT remains opaque: the in-process client must enforce GET and credential stripping, reject URL
user-info, and recheck each redirect. Name reservations are not alias/IP or data-flow isolation.
GET paths and queries can disclose data, so this is not an exfiltration-proof channel.
