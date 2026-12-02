//! The HTTP API over a runtime, and the routes that serve the web UI.
//!
//! CONTRACT (public signatures and types are fixed;
//! handlers and helpers are yours). JSON types: `crate::wire` and `ferret_agent::runtime`.
//!
//! ## Every request
//! In this order, before any handler runs (one middleware):
//! 1. `auth::host_allowed(Host, state.port)`, else `403` `{"error": "This address is not the ferret
//!    daemon's own (Host header)."}`.
//! 2. For every method other than GET and HEAD: `auth::origin_allowed(Origin, state.port)`, else
//!    `403` `{"error": "Requests from other origins are refused."}`.
//! 3. Token: `auth::bearer_token(Authorization)` must match `state.token` (`auth::token_matches`)
//!    or be a live web-session secret (`state.logins`); there are no cookies. Exceptions: `GET /`,
//!    `GET /healthz`, the static assets (page, scripts, style, icon) and `POST /api/web-sessions`. Otherwise `401`
//!    `{"error": "Missing or wrong access token. Run `ferret open`, or send the token in ~/.ferret/token as a Bearer token."}`.
//!
//! Every response carries `Cache-Control: no-store` (except `GET /api/images/{blob}`, which sets its own) and `X-Content-Type-Options: nosniff`.
//! Errors are `ErrorBody` JSON: a runtime error (`Err(sentence)`) is `404` when the sentence starts
//! with `There is no` or `No `, otherwise `409`; a body or query that does not parse is `400`
//! (`{"error": "The request body is not valid: {why}"}`); an unknown path is `404`. No handler
//! panics; a handler never holds a lock across an await.
//!
//! ## Web UI
//! - `GET /`: `ui::INDEX_HTML` (`text/html; charset=utf-8`), no authentication. With
//!   `?token=<token>` that matches → `303` to `/#code=<fresh login code>` (no cookie); with a
//!   wrong token → `401` with a small plain-text page: `Open the UI with `ferret open` (it carries
//!   the access token).` The page itself (not the redirect, not the 401) answers a request that
//!   still carries the token cookie of an older daemon (`auth::LEGACY_COOKIE`) with
//!   `Set-Cookie: auth::FORGET_LEGACY_COOKIE`, which removes it; the cookie is never a credential.
//! - `GET /app.js` and `GET /core.js` (`text/javascript; charset=utf-8`), `GET /style.css`
//!   (`text/css; charset=utf-8`). No authentication.
//! - `POST /api/login-codes` (API token only) → `{"code", "expires_in_s"}`; `POST /api/web-sessions`
//!   `{"code"}` (no Authorization) → `{"secret"}`, a bearer for the other `/api` routes.
//! - All of them carry `Content-Security-Policy: ui::CSP` and `Referrer-Policy: no-referrer`.
//! - `GET /healthz` → `200` `ok` (no token; says nothing else). `?nonce=<32..128 hex>` →
//!   `{"ok":true,"proof":hex(HMAC-SHA256(token, "ferret-healthz-v1:"+nonce))}`; any other nonce is `400`.
//!
//! ## API (all under `/api`; JSON in, JSON out)
//! | Route | Does | Answers |
//! |---|---|---|
//! | `GET /status` | `runtime.health()`, counts from `sessions(true)` and `inbox()`, `statvfs` of the ferret home on a blocking thread (`disk`, `null` when it cannot be read), `runtime.egress()` (`egress`: the sandbox self-probe's view) | `StatusView` |
//! | `GET /sessions?archived=true` | `runtime.sessions(archived)` (default false) | `[SessionInfo]` |
//! | `POST /sessions` (`NewSession`; `prior` may be left out; `create_workspace` makes a missing workspace folder) | `runtime.create_session_receipt` (`404` for a `prior` mission that does not exist, `409` for too many) | `201` `CreatedSession` (a `SessionInfo` plus `created`: the folder was made) |
//! | `GET /sessions/{id}` | the session and its children (sessions whose `parent` is it) | `SessionDetail` |
//! | `GET /sessions/{id}/records?after={seq}&limit={n}` | `runtime.stored_records` (`limit` default 500, at most 2000) | `RecordsPage` (`next_after` = last seq of the page when the page is full, else `null`); a record that comes with its stored line (read as `Event::Unknown`) is that line, verbatim |
//! | `GET /images/{blob}` | `runtime.image_named`: the blob (a full id) must be named in the `images` of some session's record | the bytes, `Content-Type` the image's mime, `Content-Disposition: inline`, `Cache-Control: private, max-age=31536000, immutable` (this route only); `404` for any other blob |
//! | `GET /sessions/{id}/stream?after={seq}` | see *Streams* | SSE |
//! | `POST /sessions/{id}/messages` (`MessageBody` + optional `request_id` or `Idempotency-Key` / `X-Request-Id` header; `attachments` may be left out, and `text` empty when there are some) | `runtime.send_message_with_id` (`400` with the sentence `texts::not_an_upload` for a path that is not an upload of the workspace) | `202` `{}` |
//! | `POST /sessions/{id}/messages` with `"when": "after_turn"` (default `"now"`; any other value is `400`; optional `request_id`) | `runtime.queue_message_with_id`: while the lead runs, the message is kept and sent when its turn ends; otherwise as `now` | `202` `{"queued": {id, text, attachments, created_ms}}` when held, `{}` when sent at once |
//! | `GET /sessions/{id}/queued` | `runtime.queued` (the lead only) | `[{id, text, attachments, created_ms}]`, oldest first |
//! | `PUT /sessions/{id}/queued/{qid}` (`{text}`) | `runtime.edit_queued` | `200` `{id, text, attachments, created_ms}`; `404` when it is no longer queued |
//! | `DELETE /sessions/{id}/queued/{qid}` | `runtime.remove_queued` | `200` `{}`; `404` when it is no longer queued |
//! | `POST /sessions/{id}/queued/{qid}/send` | `runtime.send_queued_now` (as `now`, then removed) | `202` `{}`; `404` when it is no longer queued |
//! | `POST /uploads?workspace=<abs path>&name=<file name>` (raw body, at most `UPLOAD_MAX_BYTES` = 32 MiB; `Content-Type` is the file's type when it says one) | `upload::store` into `<workspace>/.ferret/uploads/` (`docs/UPLOADS.md`); the workspace is judged as `POST /sessions` does (`plan_workspace`, nothing made) | `201` `UploadView`; `400` no or bad `workspace`/`name` (a name with nothing left after cleaning), `404` workspace missing, `409` workspace inside the ferret home or not a folder, `413` body over the cap |
//! | `POST /sessions/{id}/rules` (`RuleBody`) | `runtime.add_rule` (a child's id goes to its lead) | `202` `RuleReceipt` (`queued`: the lead is in a turn and records it at its next step) |
//! | `POST /sessions/{id}/approvals` (`ApprovalBody`; `scope` may be left out) | `runtime.approve` | `202` `RuleReceipt` |
//! | `POST /sessions/{id}/rules/{rule_id}/withdraw` (`WithdrawBody`; `reason` may be left out) | `runtime.withdraw_rule` (`404` when the mission has no such rule, `409` when it is already withdrawn) | `202` `RuleReceipt` |
//! | `POST /sessions/{id}/scope` (`ScopeBody`; `note` may be left out) | `runtime.grant_scope` (operator only; a child's id goes to its lead; `409` for no hosts or a host that is not a plain name) | `202` `ScopeReceipt` |
//! | `POST /sessions/{id}/scope/revoke` (`ScopeRevokeBody`: `hosts`, and `reason` (or `note`) that may be left out) | `runtime.revoke_scope` (operator only; a child's id goes to its lead; `404` for an unknown session, `409` for no hosts, a blank or unreadable host) | `200` `ScopeRevokeReceipt` |
//! | `POST /sessions/{id}/release` (`ReleaseBody`; `reason` required) | `runtime.release` (operator only; closes the mission without the goal established; `409` for a blank reason) | `202` `RuleReceipt` |
//! | `POST /sessions/{id}/stop` | `runtime.stop` | `202` `{}` |
//! | `POST /sessions/{id}/resume` | `runtime.resume` | `202` `{}` |
//! | `POST /sessions/{id}/compact` (alias `/reweave`) | `runtime.compact` | `202` `{}` |
//! | `POST /sessions/{id}/archive` (`ArchiveBody`) | `runtime.archive` | `200` `{}` |
//! | `POST /sessions/{id}/rename` (`RenameBody`) | `runtime.rename` | `200` `{}` |
//! | `POST /sessions/{id}/model` (`ModelBody`) | `runtime.set_session_model` | `ModelSwitchReceipt` |
//! | `GET /sessions/{id}/models` | `runtime.mission_models` | `MissionModels` |
//! | `POST /sessions/{id}/role-model` (`RoleModelBody`) | `runtime.set_role_model` | `RoleModelReceipt` |
//! | `GET /packs` | `runtime.packs` enriched from `Packs::load` | `[PackDetailView]` (name, description, default_role, intercept, requires_restricted_network, `roles`: name, description, starts_agents, top_level, `tools`, `may_spawn`, `verifier`, `read_only`; `core` first, the default role first) |
//! | `GET /models` | `runtime.default_model()`, `runtime.health()` | `ModelsView` |
//! | `POST /models/reload` | `runtime.reload_models` (no body) | `ModelsReload` |
//! | `GET /monitor` | `runtime.monitor_status()`: the monitor in shadow (M2): state (`shadow`, `degraded`, `down`), open flags, the pauses and halts folded from its log, the counts it has read, every tripwire with how often it fired by severity, the faults of its sources | `MonitorStatus` |
//! | `GET /missions/{id}/monitor?after={seq}&limit={n}&quiet={bool}` | `runtime.monitor_log`: the monitor-log entries about the mission (tripwire hits, flags, responses, pauses; `quiet` leaves out `cursor` and `heartbeat`, default true; `limit` default 200, at most 2000) | `{entries, next_after}` |
//! | `GET /monitor/reviews/{review}/input` | the exact rendered input of a review; `404` until M6 (no review exists) | `text/plain` |
//! | `GET /census` | `runtime.census()`: the last process and listener census of the sessions, found by sandbox identity (`null` until the first has finished; `?now=true` takes one first) | `CensusView` or `null` |
//! | `POST /sessions/{id}/census/kill` | `runtime.census_kill`: SIGSTOP then SIGKILL of every process the census finds for the session (`404` for an id that is not a session) | `200` `Killed` (`rounds`, `killed`, `left`) |
//! | `GET /sessions/{id}/window` | `runtime.window` | `WindowView` |
//! | `GET /sessions/{id}/mcp` | `runtime.mcp_views` | `[McpServerView]` |
//! | `POST /mcp/{server}/check` (`McpCheckBody`) | `runtime.mcp_check` | `McpCheckView` |
//! | `GET /sessions/{id}/net?limit={n}` | `runtime.net` (default 200, at most 2000) | `[NetEntry]` |
//! | `GET /exchanges/{session}?host=&after={seq}&limit={n}` | `runtime.exchanges`: the session's `exchange` records, newest last (default 200, at most 2000; `after` is a record seq) | `[ExchangeEntry]` |
//! | `GET /targets` | `runtime.target_list` | `[TargetView]` (name, scope, exclude, settings, `counts` by status) |
//! | `POST /targets` (`TargetBody`; `name` required) | `runtime.target_create` (`409` for a name in use or a scope entry that is not valid) | `201` `TargetView` |
//! | `GET /targets/{name}` | `runtime.target_show` (`404` for no such target) | `TargetView` |
//! | `PUT /targets/{name}` (`TargetBody`; what is left out stays) | `runtime.target_update` | `TargetView` |
//! | `POST /targets/{name}/import-scope` (`ScopeImportBody`, max 4 MiB) | `runtime.target_import_scope` (`404` for unknown target, `400`/`409` for parse/validation errors, `413` over 4 MiB) | `ScopeImportResult` |
//! | `GET /targets/{name}/graph?status=&kind=&under=` | `runtime.target_graph`: nodes with status, missions and evidence keys; the edges between them | `GraphView` |
//! | `GET /targets/{name}/exchanges?node=&limit={n}` | `runtime.target_exchanges`: the exchanges of every mission of the target with that node (id or locator), newest last | `[ExchangeEntry]` |
//! | `GET /targets/{name}/creds` | `runtime.creds_list` (CONTRACTS-TRAFFIC-TARGETS S7; no values) | `[ProfileSummary]` |
//! | `POST /targets/{name}/creds` (`CredsBody`: exactly one of `record`, `stop`, `set`) | `runtime.creds_record_start` / `creds_record_stop` / `creds_set` (S2; `400` for none or more than one) | `RecordStarted` / `ProfileSummary` / `ProfileSummary` |
//! | `GET /targets/{name}/creds/record/{handle}?after={n}` | `runtime.creds_record_lines` (name lines only) | `RecordLines` |
//! | `GET /targets/{name}/creds/{profile}` | `runtime.creds_show` | `ProfileShow` (`summary`, `items[{kind, name, host}]`) |
//! | `DELETE /targets/{name}/creds/{profile}` | `runtime.creds_remove` (`404` when there was none) | `204` |
//! | `GET /missions` | `runtime.missions` | `[MissionInfo]` |
//! | `GET /missions/{id}/ledger` | `runtime.ledger` | `LedgerView` |
//! | `GET /missions/{id}/sarif?repo_uri=&repo_name=&commit=&branch=&git_ref=&sanitize=true` | `runtime.sarif` (sanitized by default; pass `sanitize=false` to include secrets) | SARIF 2.1.0 JSON (`application/sarif+json`) |
//! | `GET /missions/{id}/advisory.md?finding=&format=ghsa&all=false&sanitize=true` | `render::render_advisory` over `runtime.ledger` + `runtime.blobs` (sanitized by default; `format` is `ghsa` or `asf-plain`) | Markdown or plain-text advisory (`Content-Disposition: attachment`) |
//! | `GET /missions/{id}/har?host=&limit={n}&sanitize=true` | `runtime.export_har_with_options` (sanitized by default; pass `sanitize=false` to include secrets) | HAR 1.2 JSON |
//! | `POST /missions/{id}/har` | `runtime.import_har` (max 32 MiB) | `HarImportResult` |
//! | `GET /network/noise` | `runtime.noise_status` | `NoiseStatusView` |
//! | `GET /traffic/rewrite-rules` | `runtime.rewrite_list` (sensitive values redacted) | `[RewriteRule]` |
//! | `POST /traffic/rewrite-rules` (`RewriteRule`) | `runtime.rewrite_create` (created disabled) | `201` `RewriteRule` |
//! | `PUT /traffic/rewrite-rules/{id}` (`RewriteRule`) | `runtime.rewrite_update` | `RewriteRule` |
//! | `POST /traffic/rewrite-rules/{id}/toggle` (`ToggleBody`) | `runtime.rewrite_toggle` | `RewriteRule` |
//! | `DELETE /traffic/rewrite-rules/{id}` | `runtime.rewrite_delete` | `204` |
//! | `GET /missions/{id}/score` | `runtime.score` | `ScoreView` |
//! | `GET /inbox` | `runtime.inbox` | `[InboxEntry]` |
//! | `POST /inbox/{item_id}` (`AnswerBody` + optional `request_id` or `Idempotency-Key` / `X-Request-Id` header) | `runtime.answer_with_id` | `202` `{}` |
//! | `GET /blobs/{handle}` | `blobs.resolve` + `meta` | `BlobRef` |
//! | `GET /blobs/{handle}/raw` | the stored bytes | `application/octet-stream`, `Content-Disposition: attachment` |
//! | `GET /blobs/{handle}/lines?start={a}&end={b}` | `blobs.read_lines` (1-based inclusive; default `1..=2000`; at most 5000 lines per call) | `LinesView` |
//! | `GET /fs/dirs?path={absolute or ~}` | `fsview::list_dirs` (default: the daemon user's home; folders only, no file names, sizes or contents; the ferret home is refused) | `DirsView` (`path`, `parent`, `home`, `entries[{name, path, hidden, link}]`, `more`, optional `git{dirty, changed, branch?}`) |
//! | `GET /sessions/{id}/files?path={relative}` | `fsview::list_files` in the session's canonical workspace (`meta.workspace`); `..`, absolute paths, links that leave the workspace, `.ferret` and anything inside the ferret home are refused; the folder is read through one open descriptor; read-only, registers no observation | `FilesView` (`root`, `path`, `entries[{name, kind, size, mtime_ms, hidden, note?, error?}]`, `more`) |
//! | `GET /sessions/{id}/files/lines?path={relative}&start={n}&count={n}` | `fsview::read_file_lines` (`start` default 1, `count` default 2000, at most 5000; at most 32 MiB of a file is read) | `FileLinesView` (`path`, `text`, `first`, `last`, `total`, `total_lines`, `bytes`, `mtime_ms`, `binary`) |
//! | `GET /sessions/{id}/files/raw?path={relative}` | `fsview::read_file_raw` (complete file bytes up to 32 MiB under the same workspace/symlink/`.ferret` checks) | `application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` |
//! | `GET /events?deltas=true` | see *Streams* | SSE |
//! | `POST /gc` (`GcBody`) | `runtime.gc(apply, None)` | `200` `SweepReport` |
//! | `POST /panic` (optional `PanicBody` or empty body) | `runtime.panic_stop_all` (emergency kill-switch: sever tunnels, stop sessions, tear down boxes, disable rewrites) | `200` `PanicReport` |
//! | `POST /shutdown` | cancels `state.shutdown` | `202` `{}` |
//!
//! A session id that no session has is `404` `{"error": "There is no session {id}."}`; a handle
//! that does not resolve is `404` `{"error": "There is no stored output {handle}."}`. Blob bytes are
//! read with `spawn_blocking`.
//!
//! ## Streams (server-sent events)
//! Every event is one `data:` line holding one JSON object: a `BusEvent` in its serde form
//! (`{"type": "record", …}`). No `event:` field is used. A comment line (`: keep-alive`) is sent
//! every 15 s. Response headers: `Content-Type: text/event-stream`, `Cache-Control: no-store`,
//! `X-Accel-Buffering: no`.
//!
//! - `GET /events`: every `BusEvent` as published, except `Delta` unless `deltas=true`.
//! - `GET /sessions/{id}/stream`: first the session's records after `after` (query parameter; else
//!   the `Last-Event-ID` header; else from the beginning) as `Record` events, then live `Record`,
//!   `Delta` and `Status` events of that session. No record is skipped and none is sent twice:
//!   subscribe to the bus **before** reading the log, read the log in pages until a page is not
//!   full, remember the last seq sent, and drop live records at or below it. Record events carry
//!   `id: {seq}`. The stream starts with one `Status` event holding the session's current status.
//!   The log is read with `runtime.stored_records`, and a replayed record that comes with its stored
//!   line is sent with that line as its `record`, as the records route serves it. (Live records are
//!   records this build has just written, which it always reads in full.)
//! - A carriage return in a data line (whitespace between the tokens of a stored line) is sent as a
//!   space: an SSE line cannot hold one.
//! - `{"type": "queued", "session": id}` is sent on the events stream and on that session's stream whenever its
//!   queued messages change (added, edited, removed, sent now, recorded when a turn ends, discarded by an
//!   archive); read `GET /sessions/{id}/queued` again.
//! - A subscriber that falls behind (`RecvError::Lagged(n)`) is sent `{"type": "lagged", "missed":
//!   n}` and the stream goes on. A stream ends when the client goes away or the daemon shuts down.
//!
//! Tests required (a real `Runtime` over a temporary home with a `ferret_model::mock::MockServer`
//! as the model and `SandboxMode::None`; requests through `tower::ServiceExt::oneshot` or a bound
//! listener and `reqwest`; no real network):
//! - the three gates: wrong Host, foreign Origin on POST (and allowed on GET), missing/wrong token,
//!   token by header; a cookie carrying the token is refused; `/`, the static assets and `/healthz`
//!   need nothing; `GET /?token=` redirects to `/#code=` and sets no cookie; a wrong token on
//!   `/?token=` is 401; the index page expires the token cookie of an older daemon and nothing
//!   else ever sends `Set-Cookie`;
//! - login codes: minted with the API token only, exchanged once, refused when wrong, used or
//!   expired; a web-session secret opens `/api` but cannot mint codes; the Host and Origin checks
//!   apply to the exchange; outstanding codes and web sessions are bounded;
//! - UI files, the 401 page and the redirect carry the CSP; every response has `no-store` and
//!   `nosniff`;
//! - create a session with a message, then: it is listed; its records page (`limit=2` pages through
//!   with `next_after`); its detail has children after a spawn; `window`; `status` counts;
//! - `stream`: replays from the start, then delivers a record appended after the stream opened;
//!   `after` and `Last-Event-ID` skip what was seen; no duplicate around the replay/live boundary
//!   (send a message while the replay is being read);
//! - a record of a kind this build does not know and an opaque one, with extra fields and a carriage
//!   return between tokens, are served by the records route (byte for byte, readable as a
//!   `RecordsPage`) and by the stream replay with every field, and leave the window unchanged;
//! - `events` without and with `deltas`;
//! - message / stop / resume / archive / answer round trips, and their refusals as 409 with the
//!   runtime's sentence; unknown session and unknown handle as 404; a bad body as 400;
//! - blob meta, raw and lines (range clamped, default range);
//! - `POST /shutdown` cancels the token.

use crate::auth;
use crate::fsview;
use crate::ui;
use crate::wire::{
    ApprovalBody, ArchiveBody, CreatedSession, DirsView, DiskSpace, ErrorBody, FileLinesView, FilesView, GcBody,
    LinesView, McpCheckBody, MessageWhen, ModelBody, ModelsView, PackDetailView, PackRoleDetailView, PanicBody,
    QueuedEditBody, QueuedReceipt, ReleaseBody, RenameBody, RoleModelBody, RuleBody, ScopeBody, ScopeImportBody,
    ScopeRevokeBody, SessionDetail, SignalHealth, StatusView, UploadView, WithdrawBody,
};
use axum::body::{Body, Bytes};
use axum::extract::rejection::BytesRejection;
use axum::extract::rejection::QueryRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ferret_agent::runtime::{BusEvent, NewSession, Runtime, SessionInfo, TargetBody};
use ferret_agent::session::Phase;
use ferret_core::event::{Event as LogEvent, Seq};
use ferret_core::log::StoredRecord;
use ferret_core::{BlobRef, MissionId, Record, SessionId};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;
use serde_json::value::RawValue;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

/// What the handlers share.
#[derive(Clone)]
pub struct ApiState {
    pub runtime: Runtime,
    pub token: Arc<String>,
    /// The address the listener is bound to, as text (`127.0.0.1:7878`).
    pub bind: String,
    /// Its port, for the Host and Origin checks.
    pub port: u16,
    pub started_ms: u64,
    /// Cancelled by `POST /api/shutdown`; the server stops when it is.
    pub shutdown: CancellationToken,
    /// Login codes and web-session secrets of the web UI.
    pub logins: Arc<auth::Logins>,
    /// Sliding-window rate limiter for failed bearer auth and login-code attempts.
    pub auth_limiter: Arc<auth::AuthRateLimiter>,
    /// Live health of the optional two-way Signal bridge.
    pub signal_health: Arc<SignalHealth>,
}

/// Records per page while a stream replays the log.
const REPLAY_PAGE: usize = 500;
const RECORDS_DEFAULT: usize = 500;
const RECORDS_MAX: usize = 2_000;
const NET_DEFAULT: usize = 200;
const NET_MAX: usize = 2_000;
const MONITOR_LOG_DEFAULT: usize = 200;
const MONITOR_LOG_MAX: usize = 2_000;
const EXCHANGES_DEFAULT: usize = 200;
const EXCHANGES_MAX: usize = 2_000;
const LINES_DEFAULT_END: u64 = 2_000;
const LINES_MAX: u64 = 5_000;
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const HAR_IMPORT_MAX_BYTES: usize = 32 * 1024 * 1024;
const SCOPE_IMPORT_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Events a stream task may queue for a client that reads slowly before it waits for it.
const STREAM_BUFFER: usize = 256;

const UI_NOT_OPENED: &str = "Open the UI with `ferret open` (it carries the access token).";

/// The whole application: UI routes, `/api`, and the gates in front of both.
pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.js", get(|| async { asset("text/javascript; charset=utf-8", ui::APP_JS) }))
        .route("/core.js", get(|| async { asset("text/javascript; charset=utf-8", ui::CORE_JS) }))
        .route("/style.css", get(|| async { asset("text/css; charset=utf-8", ui::STYLE_CSS) }))
        .route("/favicon.svg", get(|| async { asset("image/svg+xml", ui::FAVICON_SVG) }))
        .route("/healthz", get(healthz))
        .route("/api/login-codes", post(login_code))
        .route("/api/web-sessions", post(web_session))
        .route("/api/status", get(status))
        .route("/api/sessions", get(list_sessions).post(create_session))
        .route("/api/sessions/{id}", get(session_detail))
        .route("/api/sessions/{id}/records", get(records))
        .route("/api/sessions/{id}/stream", get(session_stream))
        .route("/api/sessions/{id}/messages", post(message))
        .route("/api/sessions/{id}/queued", get(queued_list))
        .route("/api/sessions/{id}/queued/{qid}", put(queued_edit).delete(queued_remove))
        .route("/api/sessions/{id}/queued/{qid}/send", post(queued_send))
        .route("/api/sessions/{id}/rules", post(add_rule))
        .route("/api/sessions/{id}/approvals", post(approve))
        .route("/api/sessions/{id}/rules/{rule_id}/withdraw", post(withdraw_rule))
        .route("/api/sessions/{id}/scope", post(grant_scope))
        .route("/api/sessions/{id}/scope/revoke", post(revoke_scope))
        .route("/api/sessions/{id}/release", post(release))
        .route("/api/sessions/{id}/stop", post(stop))
        .route("/api/sessions/{id}/resume", post(resume))
        .route("/api/sessions/{id}/compact", post(compact))
        .route("/api/sessions/{id}/reweave", post(compact))
        .route("/api/sessions/{id}/archive", post(archive))
        .route("/api/sessions/{id}/rename", post(rename))
        .route("/api/sessions/{id}/model", post(set_model))
        .route("/api/sessions/{id}/models", get(mission_models))
        .route("/api/sessions/{id}/role-model", post(set_role_model))
        .route("/api/packs", get(packs))
        .route("/api/models", get(models))
        .route("/api/models/reload", post(reload_models))
        .route("/api/monitor", get(monitor_status))
        .route("/api/missions/{id}/monitor", get(monitor_log))
        .route("/api/monitor/reviews/{review}/input", get(monitor_review_input))
        .route("/api/census", get(census))
        .route("/api/sessions/{id}/census/kill", post(census_kill))
        .route("/api/sessions/{id}/window", get(window))
        .route("/api/sessions/{id}/mcp", get(mcp_servers))
        .route("/api/mcp/{server}/check", post(mcp_check))
        .route("/api/sessions/{id}/net", get(net))
        .route("/api/exchanges/{session}", get(session_exchanges))
        .route("/api/targets", get(targets).post(target_create))
        .route("/api/targets/{name}", get(target_show).put(target_update))
        .route(
            "/api/targets/{name}/import-scope",
            post(target_import_scope).layer(DefaultBodyLimit::max(SCOPE_IMPORT_MAX_BYTES)),
        )
        .route("/api/targets/{name}/graph", get(target_graph))
        .route("/api/targets/{name}/exchanges", get(target_exchanges))
        .route("/api/targets/{name}/creds", get(creds_list).post(creds_post))
        .route("/api/targets/{name}/creds/record/{handle}", get(creds_record_lines))
        .route("/api/targets/{name}/creds/{profile}", get(creds_show).delete(creds_remove))
        .route("/api/missions", get(missions))
        .route("/api/missions/{id}/ledger", get(ledger))
        .route("/api/missions/{id}/sarif", get(mission_sarif))
        .route("/api/missions/{id}/advisory.md", get(mission_advisory))
        .route(
            "/api/missions/{id}/har",
            get(mission_har_export).post(mission_har_import).layer(DefaultBodyLimit::max(HAR_IMPORT_MAX_BYTES)),
        )
        .route("/api/network/noise", get(network_noise))
        .route("/api/traffic/rewrite-rules", get(rewrite_list).post(rewrite_create))
        .route("/api/traffic/rewrite-rules/{id}", put(rewrite_update).delete(rewrite_delete))
        .route("/api/traffic/rewrite-rules/{id}/toggle", post(rewrite_toggle))
        .route("/api/missions/{id}/score", get(score))
        .route("/api/inbox", get(inbox))
        .route("/api/inbox/{item_id}", post(answer))
        .route("/api/blobs/{handle}", get(blob_meta))
        .route("/api/blobs/{handle}/raw", get(blob_raw))
        .route("/api/blobs/{handle}/lines", get(blob_lines))
        .route("/api/images/{blob}", get(image))
        .route("/api/fs/dirs", get(fs_dirs))
        .route("/api/sessions/{id}/files", get(session_files))
        .route("/api/sessions/{id}/files/lines", get(session_file_lines))
        .route("/api/sessions/{id}/files/raw", get(session_file_raw))
        .route("/api/uploads", post(upload).layer(DefaultBodyLimit::max(UPLOAD_MAX_BYTES)))
        .route("/api/events", get(events))
        .route("/api/gc", post(gc))
        .route("/api/panic", post(panic_stop_all))
        .route("/api/shutdown", post(shutdown))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), gate))
        .with_state(state)
}

// ---------------------------------------------------------------------------------------------
// Errors and small helpers

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> ApiError {
        ApiError { status, message: message.into() }
    }

    fn bad_body(why: impl std::fmt::Display) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, format!("The request body is not valid: {why}"))
    }

    fn bad_query(why: impl std::fmt::Display) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, format!("The request query is not valid: {why}"))
    }

    fn no_session(id: &str) -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, format!("There is no session {id}."))
    }

    fn no_blob(handle: &str) -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, format!("There is no stored output {handle}."))
    }

    /// `candidates` holds at most `BLOB_CANDIDATES + 1` ids; the extra one only says there are more than are listed.
    fn ambiguous_blob(handle: &str, candidates: &[ferret_core::BlobId]) -> ApiError {
        let listed = &candidates[..candidates.len().min(BLOB_CANDIDATES)];
        // Long enough to tell the listed ones apart: past what they share, and never under the usual 16.
        let shared = listed
            .iter()
            .skip(1)
            .map(|c| c.as_str().bytes().zip(listed[0].as_str().bytes()).take_while(|(a, b)| a == b).count())
            .min()
            .unwrap_or(0);
        let width = (shared + 4).clamp(16, 64);
        let ids: Vec<String> = listed.iter().map(|c| c.as_str().chars().take(width).collect()).collect();
        let count = if candidates.len() > BLOB_CANDIDATES { "several".to_string() } else { listed.len().to_string() };
        ApiError::new(
            StatusCode::CONFLICT,
            format!("The handle {handle} matches {count} stored outputs ({}). Give more of the id.", ids.join(", ")),
        )
    }

    fn unreadable_blob(handle: &str, why: impl std::fmt::Display) -> ApiError {
        ApiError::new(StatusCode::CONFLICT, format!("Cannot read stored output {handle}: {why}."))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorBody { error: self.message })).into_response()
    }
}

type Res<T> = Result<T, ApiError>;

/// A runtime refusal: `404` when it says something does not exist, else `409`.
fn rt_err(sentence: String) -> ApiError {
    let status = if sentence.starts_with("There is no") || sentence.starts_with("No ") {
        StatusCode::NOT_FOUND
    } else if sentence.starts_with("Attach files with POST /api/uploads first") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::CONFLICT
    };
    ApiError::new(status, sentence)
}

fn accepted() -> Response {
    (StatusCode::ACCEPTED, Json(json!({}))).into_response()
}

fn ok_empty() -> Response {
    (StatusCode::OK, Json(json!({}))).into_response()
}

type RawQuery = Result<Query<HashMap<String, String>>, QueryRejection>;

fn params(q: RawQuery) -> Res<HashMap<String, String>> {
    q.map(|Query(m)| m).map_err(|e| ApiError::bad_query(e.body_text()))
}

fn number(q: &HashMap<String, String>, key: &str) -> Res<Option<u64>> {
    match q.get(key) {
        None => Ok(None),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| ApiError::bad_query(format!("{key} must be a whole number, not \"{v}\"."))),
    }
}

fn flag(q: &HashMap<String, String>, key: &str) -> Res<Option<bool>> {
    match q.get(key).map(|v| v.trim()) {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(v) => Err(ApiError::bad_query(format!("{key} must be true or false, not \"{v}\"."))),
    }
}

fn json_body<T: DeserializeOwned>(body: &Bytes) -> Res<T> {
    serde_json::from_slice(body).map_err(ApiError::bad_body)
}

fn clamp_limit(requested: Option<u64>, default: usize, max: usize) -> usize {
    requested.map(|n| usize::try_from(n).unwrap_or(max)).unwrap_or(default).clamp(1, max)
}

/// How many candidate ids an ambiguous-handle answer lists at most.
const BLOB_CANDIDATES: usize = 5;

/// The stored output a handle means; an ambiguous handle is a 409 that lists the candidates, anything else 404.
fn resolve_blob(blobs: &ferret_core::blob::BlobStore, handle: &str) -> Res<ferret_core::BlobId> {
    blobs.resolve(handle).map_err(|_| {
        let candidates = blobs.candidates(handle, BLOB_CANDIDATES + 1);
        if candidates.len() > 1 {
            ApiError::ambiguous_blob(handle, &candidates)
        } else {
            ApiError::no_blob(handle)
        }
    })
}

/// Run blocking work off the async threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r,
        Err(_) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The daemon could not finish that read; try the request again.",
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// The gates

fn presented(headers: &HeaderMap) -> Option<String> {
    auth::bearer_token(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()))
}

/// Whether the request carries the API token itself.
fn token_ok(state: &ApiState, headers: &HeaderMap) -> bool {
    presented(headers).is_some_and(|t| auth::token_matches(&state.token, &t))
}

/// Whether the request carries the API token or a web-session secret.
fn bearer_ok(state: &ApiState, headers: &HeaderMap) -> bool {
    presented(headers).is_some_and(|t| auth::token_matches(&state.token, &t) || state.logins.session_ok(&t))
}

const UNAUTHORIZED: &str =
    "Missing or wrong access token. Run `ferret open`, or send the token in ~/.ferret/token as a Bearer token.";

fn refusal(status: StatusCode, message: &str) -> Response {
    ApiError::new(status, message).into_response()
}

fn too_many_auth_failures(retry_after: u64) -> Response {
    let mut response = refusal(
        StatusCode::TOO_MANY_REQUESTS,
        &format!("Too many failed authentication attempts. Try again in {retry_after} seconds."),
    );
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, val);
    }
    response
}

fn too_many_auth_failures_plain(retry_after: u64) -> Response {
    let mut response = Response::new(Body::from(format!(
        "Too many failed authentication attempts. Try again in {retry_after} seconds."
    )));
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, val);
    }
    with_ui_headers(response)
}

/// The one middleware: Host, then Origin (unsafe methods), then the token; and the headers every
/// response carries.
async fn gate(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    let response = admit(&state, req, next).await;
    seal(response)
}

async fn admit(state: &ApiState, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !auth::host_allowed(host, state.port) {
        return refusal(StatusCode::FORBIDDEN, "This address is not the ferret daemon's own (Host header).");
    }
    let method = req.method();
    if method != Method::GET && method != Method::HEAD {
        // An Origin that is not text cannot be ours.
        let origin = headers.get(header::ORIGIN).map(|v| v.to_str().unwrap_or("?"));
        if !auth::origin_allowed(origin, state.port) {
            return refusal(StatusCode::FORBIDDEN, "Requests from other origins are refused.");
        }
    }
    // The page and its scripts hold no secret; a login code is its own credential.
    let path = req.uri().path();
    let exempt = (method == Method::GET
        && matches!(path, "/" | "/healthz" | "/app.js" | "/core.js" | "/style.css" | "/favicon.svg"))
        || (method == Method::POST && path == "/api/web-sessions");
    if !exempt && !bearer_ok(state, headers) {
        if let Some(retry_after) = state.auth_limiter.record_bearer_failure() {
            return too_many_auth_failures(retry_after);
        }
        return refusal(StatusCode::UNAUTHORIZED, UNAUTHORIZED);
    }
    next.run(req).await
}

fn seal(mut response: Response) -> Response {
    // axum answers a known path with the wrong method with an empty 405; give it the usual body.
    if response.status() == StatusCode::METHOD_NOT_ALLOWED && !response.headers().contains_key(header::CONTENT_TYPE) {
        let allow = response.headers().get(header::ALLOW).cloned();
        response = refusal(StatusCode::METHOD_NOT_ALLOWED, "That method is not allowed on this path.");
        if let Some(allow) = allow {
            response.headers_mut().insert(header::ALLOW, allow);
        }
    }
    let headers = response.headers_mut();
    // The one route that sets its own policy is the immutable image; everything else is never stored.
    let immutable = headers.get(header::CACHE_CONTROL).is_some_and(|v| v.as_bytes().starts_with(b"private, max-age="));
    if !immutable {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// `GET /healthz` answers `ok`; with `?nonce=<hex>` it answers `{"ok":true,"proof":…}`, which only a holder of the
/// API token can compute, so a client can tell this home's daemon from any other listener before it sends the token.
async fn healthz(State(s): State<ApiState>, q: RawQuery) -> Res<Response> {
    let q = params(q)?;
    let Some(nonce) = q.get("nonce") else { return Ok("ok".into_response()) };
    if !auth::valid_nonce(nonce) {
        return Err(ApiError::bad_query("nonce must be 32 to 128 hexadecimal characters."));
    }
    let proof = auth::healthz_proof(&s.token, nonce).ok_or_else(|| {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "The daemon cannot compute a proof with its access token.")
    })?;
    Ok(Json(json!({ "ok": true, "proof": proof })).into_response())
}

async fn not_found() -> Response {
    refusal(StatusCode::NOT_FOUND, "There is no such path on the ferret daemon.")
}

// ---------------------------------------------------------------------------------------------
// Web UI

fn with_ui_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    if let Ok(csp) = HeaderValue::from_str(ui::CSP) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    with_ui_headers(response)
}

fn unauthorized_page() -> Response {
    let mut response = Response::new(Body::from(UI_NOT_OPENED));
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    with_ui_headers(response)
}

async fn index(State(s): State<ApiState>, headers: HeaderMap, q: RawQuery) -> Response {
    let query = q.map(|Query(m)| m).unwrap_or_default();
    // Older clients open `/?token=`: trade the token for a login code in the fragment, which the
    // browser never sends anywhere, and set no cookie.
    if let Some(token) = query.get("token") {
        if !auth::token_matches(&s.token, token) {
            if let Some(retry_after) = s.auth_limiter.record_bearer_failure() {
                return too_many_auth_failures_plain(retry_after);
            }
            return unauthorized_page();
        }
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::SEE_OTHER;
        if let Ok(location) = HeaderValue::from_str(&format!("/#code={}", s.logins.mint_code())) {
            response.headers_mut().insert(header::LOCATION, location);
        }
        return with_ui_headers(response);
    }
    let mut response = asset("text/html; charset=utf-8", ui::INDEX_HTML);
    // A browser that signed in to an older daemon still holds the API token in a cookie and sends
    // it to every port on this host. It opens nothing here; tell the browser to drop it.
    if headers.get_all(header::COOKIE).iter().any(|v| v.to_str().is_ok_and(auth::names_legacy_cookie)) {
        response.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static(auth::FORGET_LEGACY_COOKIE));
    }
    response
}

/// `POST /api/login-codes`: a single-use code for the web UI. Only the API token may ask.
async fn login_code(State(s): State<ApiState>, headers: HeaderMap) -> Response {
    if !token_ok(&s, &headers) {
        if let Some(retry_after) = s.auth_limiter.record_bearer_failure() {
            return too_many_auth_failures(retry_after);
        }
        return refusal(StatusCode::UNAUTHORIZED, UNAUTHORIZED);
    }
    let code = s.logins.mint_code();
    Json(json!({ "code": code, "expires_in_s": auth::CODE_TTL.as_secs() })).into_response()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    code: String,
}

/// `POST /api/web-sessions`: a login code for a web-session secret.
async fn web_session(State(s): State<ApiState>, body: Bytes) -> Res<Response> {
    if let Some(retry_after) = s.auth_limiter.login_retry_after() {
        return Ok(too_many_auth_failures(retry_after));
    }
    let body: CodeBody = json_body(&body)?;
    match s.logins.redeem(&body.code) {
        Some(secret) => Ok(Json(json!({ "secret": secret })).into_response()),
        None => {
            if let Some(retry_after) = s.auth_limiter.record_login_failure() {
                return Ok(too_many_auth_failures(retry_after));
            }
            Ok(refusal(StatusCode::UNAUTHORIZED, UNAUTHORIZED))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// API: sessions, missions, inbox

/// Free and total bytes of the volume that holds `path` (`statvfs`); `None` when they cannot be read.
fn disk_space(path: &std::path::Path) -> Option<DiskSpace> {
    ferret_agent::runtime::volume_space(path).map(|(free_bytes, total_bytes)| DiskSpace { free_bytes, total_bytes })
}

async fn status(State(s): State<ApiState>) -> Json<StatusView> {
    let models = s.runtime.health().await;
    // Off the async threads: the ferret home may be on a slow mount. A task that fails reads as unknown.
    let home = s.runtime.paths().home.clone();
    let disk = tokio::task::spawn_blocking(move || disk_space(&home)).await.ok().flatten();
    let sessions = s.runtime.sessions(true);
    let inbox_open = s.runtime.inbox().len();
    let default_model = {
        let dm = s.runtime.default_model();
        (!dm.is_empty()).then_some(dm)
    };
    let signal = s.signal_health.snapshot_if_enabled();
    Json(StatusView {
        version: env!("CARGO_PKG_VERSION").to_string(),
        pid: std::process::id(),
        started_ms: s.started_ms,
        bind: s.bind.clone(),
        proxy_port: s.runtime.proxy_port(),
        home: s.runtime.paths().home.display().to_string(),
        sandbox: s.runtime.config().sandbox.mode.as_str().to_string(),
        network: s.runtime.config().network.mode.as_str().to_string(),
        disk,
        models,
        sessions_total: sessions.len(),
        sessions_active: sessions.iter().filter(|i| i.active).count(),
        sessions_running: sessions.iter().filter(|i| i.status.phase == Phase::Running).count(),
        inbox_open,
        egress: Some(s.runtime.egress()),
        monitor: s.runtime.monitor_status().map(|m| crate::wire::MonitorBrief {
            state: m.state,
            open_flags: m.open_flags,
            egress_unbounded: m.egress_unbounded,
        }),
        default_model,
        signal,
    })
}

async fn list_sessions(State(s): State<ApiState>, q: RawQuery) -> Res<Json<Vec<SessionInfo>>> {
    let archived = flag(&params(q)?, "archived")?.unwrap_or(false);
    Ok(Json(s.runtime.sessions(archived)))
}

async fn create_session(State(s): State<ApiState>, body: Bytes) -> Res<Response> {
    let new: NewSession = json_body(&body)?;
    let (info, created) = s.runtime.create_session_receipt(new).await.map_err(rt_err)?;
    Ok((StatusCode::CREATED, Json(CreatedSession { info, created })).into_response())
}

fn known(s: &ApiState, id: &str) -> Res<SessionInfo> {
    s.runtime.session(&SessionId::from(id)).ok_or_else(|| ApiError::no_session(id))
}

async fn session_detail(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Json<SessionDetail>> {
    let info = known(&s, &id)?;
    let mut children: Vec<SessionInfo> =
        s.runtime.sessions(true).into_iter().filter(|c| c.meta.parent.as_ref() == Some(&info.meta.id)).collect();
    // `sessions` lists newest first; children are shown oldest first.
    children.reverse();
    let rt = s.runtime.clone();
    let sid = info.meta.id.clone();
    let last_seq = blocking(move || Ok(rt.last_seq(&sid).ok().flatten())).await?;
    Ok(Json(SessionDetail { info, children, last_seq }))
}

/// A record as the records route serves it: re-encoded from what this build read, or, for one read as
/// `Event::Unknown` (a kind this build does not know, or an opaque record), its line as stored, so that
/// every field reaches the client.
#[derive(Serialize)]
#[serde(untagged)]
enum Served {
    Read(Box<Record>),
    Stored(Box<RawValue>),
}

/// `GET /api/sessions/{id}/records`: the shape of `RecordsPage`, each record as [`Served`].
#[derive(Serialize)]
struct ServedPage {
    records: Vec<Served>,
    next_after: Option<Seq>,
    prev_before: Option<Seq>,
}

/// The stored line of a record read as `Event::Unknown`, as JSON to send as it is.
fn stored_json(stored: &mut StoredRecord) -> Option<Box<RawValue>> {
    stored.line.take().and_then(|line| RawValue::from_string(line).ok())
}

fn served(mut stored: StoredRecord) -> Served {
    match stored_json(&mut stored) {
        Some(line) => Served::Stored(line),
        None => Served::Read(Box::new(stored.record)),
    }
}

async fn records(State(s): State<ApiState>, Path(id): Path<String>, q: RawQuery) -> Res<Json<ServedPage>> {
    let q = params(q)?;
    let after = number(&q, "after")?;
    let before = number(&q, "before")?;
    let limit = clamp_limit(number(&q, "limit")?, RECORDS_DEFAULT, RECORDS_MAX);
    if after.is_some() && before.is_some() {
        return Err(ApiError::bad_query("after and before cannot be asked together: pick the direction to page in."));
    }
    // The log is read from disk; keep that off the async workers.
    let runtime = s.runtime.clone();
    if let Some(before) = before {
        // The `limit` records before `before`, oldest first, clamped to the log's readable end so
        // tail requests (e.g. `before=9007199254740991` or `before=u64::MAX`) return the tail page.
        let records =
            blocking(move || runtime.stored_records_before(&SessionId::from(id), before, limit).map_err(rt_err))
                .await?;
        let prev_before = records.first().map(|r| r.record.seq).filter(|&seq| seq > 0);
        return Ok(Json(ServedPage {
            records: records.into_iter().map(served).collect(),
            next_after: None,
            prev_before,
        }));
    }
    let records = blocking(move || runtime.stored_records(&SessionId::from(id), after, limit).map_err(rt_err)).await?;
    let next_after = if records.len() >= limit { records.last().map(|r| r.record.seq) } else { None };
    Ok(Json(ServedPage { records: records.into_iter().map(served).collect(), next_after, prev_before: None }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageRequest {
    text: String,
    #[serde(default)]
    attachments: Vec<String>,
    #[serde(default)]
    when: MessageWhen,
    #[serde(default)]
    request_id: Option<String>,
}

fn header_request_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("idempotency-key")
        .or_else(|| headers.get("x-request-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

async fn message(State(s): State<ApiState>, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Res<Response> {
    let body: MessageRequest = json_body(&body)?;
    let req_id = body.request_id.or_else(|| header_request_id(&headers));
    let id = SessionId::from(id);
    if body.when == MessageWhen::AfterTurn {
        return match s
            .runtime
            .queue_message_with_id(&id, &body.text, &body.attachments, req_id.as_deref())
            .await
            .map_err(rt_err)?
        {
            Some(queued) => Ok((StatusCode::ACCEPTED, Json(QueuedReceipt { queued })).into_response()),
            None => Ok(accepted()),
        };
    }
    s.runtime.send_message_with_id(&id, &body.text, &body.attachments, req_id.as_deref()).await.map_err(rt_err)?;
    Ok(accepted())
}

async fn queued_list(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    let queued = s.runtime.queued(&SessionId::from(id)).map_err(rt_err)?;
    Ok(Json(queued).into_response())
}

async fn queued_edit(State(s): State<ApiState>, Path((id, qid)): Path<(String, String)>, body: Bytes) -> Res<Response> {
    let body: QueuedEditBody = json_body(&body)?;
    let queued = s.runtime.edit_queued(&SessionId::from(id), &qid, &body.text).await.map_err(rt_err)?;
    Ok(Json(queued).into_response())
}

async fn queued_remove(State(s): State<ApiState>, Path((id, qid)): Path<(String, String)>) -> Res<Response> {
    s.runtime.remove_queued(&SessionId::from(id), &qid).await.map_err(rt_err)?;
    Ok(ok_empty())
}

async fn queued_send(State(s): State<ApiState>, Path((id, qid)): Path<(String, String)>) -> Res<Response> {
    s.runtime.send_queued_now(&SessionId::from(id), &qid).await.map_err(rt_err)?;
    Ok(accepted())
}

/// The most an upload may hold: the Files viewer's read cap.
const UPLOAD_MAX_BYTES: usize = fsview::READ_CAP as usize;

/// `POST /api/uploads?workspace=&name=`: the raw body becomes `<workspace>/.ferret/uploads/<name>`.
async fn upload(
    State(s): State<ApiState>,
    q: RawQuery,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Res<Response> {
    let q = params(q)?;
    let Some(workspace) = q.get("workspace").filter(|w| !w.trim().is_empty()) else {
        return Err(ApiError::bad_query("workspace is required: the absolute path of the workspace folder"));
    };
    let Some(name) = q.get("name").filter(|n| !n.trim().is_empty()) else {
        return Err(ApiError::bad_query("name is required: the file's name"));
    };
    if !(workspace.starts_with('/') || workspace.starts_with('~')) {
        return Err(ApiError::bad_query(format!("workspace must be an absolute path, not \"{workspace}\".")));
    }
    let body = body.map_err(|e| {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "The upload is larger than {} MiB, the most the daemon stores. Send a smaller file.",
                    UPLOAD_MAX_BYTES >> 20
                ),
            )
        } else {
            ApiError::bad_body(e.body_text())
        }
    })?;
    let given = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_string);
    let (paths, workspace, name) = (s.runtime.paths().clone(), workspace.clone(), name.clone());
    let view: UploadView = blocking(move || {
        let root = match ferret_agent::runtime::plan_workspace(&paths, std::path::Path::new(&workspace), false) {
            Ok(ferret_agent::runtime::WorkspacePlan::Existing(root)) => root,
            Ok(_) => {
                return Err(ApiError::new(StatusCode::NOT_FOUND, format!("The workspace {workspace} does not exist.")));
            }
            Err(e) if e.contains("does not exist") => return Err(ApiError::new(StatusCode::NOT_FOUND, e)),
            Err(e) => return Err(ApiError::new(StatusCode::CONFLICT, e)),
        };
        crate::upload::store(&root, &name, &body, given.as_deref()).map_err(|e| {
            if e.contains("file name") {
                ApiError::bad_query(e)
            } else {
                ApiError::new(StatusCode::CONFLICT, e)
            }
        })
    })
    .await?;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn add_rule(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: RuleBody = json_body(&body)?;
    let receipt = s.runtime.add_rule(&SessionId::from(id), &body.text).await.map_err(rt_err)?;
    Ok((StatusCode::ACCEPTED, Json(receipt)).into_response())
}

async fn approve(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: ApprovalBody = json_body(&body)?;
    let receipt = s.runtime.approve(&SessionId::from(id), &body.text, &body.scope).await.map_err(rt_err)?;
    Ok((StatusCode::ACCEPTED, Json(receipt)).into_response())
}

async fn withdraw_rule(
    State(s): State<ApiState>,
    Path((id, rule_id)): Path<(String, String)>,
    body: Bytes,
) -> Res<Response> {
    let body: WithdrawBody = json_body(&body)?;
    let receipt = s.runtime.withdraw_rule(&SessionId::from(id), &rule_id, &body.reason).await.map_err(rt_err)?;
    Ok((StatusCode::ACCEPTED, Json(receipt)).into_response())
}

async fn grant_scope(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: ScopeBody = json_body(&body)?;
    let receipt =
        s.runtime.grant_scope(&SessionId::from(id), &body.hosts, body.note.as_deref()).await.map_err(rt_err)?;
    Ok((StatusCode::ACCEPTED, Json(receipt)).into_response())
}

async fn revoke_scope(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: ScopeRevokeBody = json_body(&body)?;
    let receipt =
        s.runtime.revoke_scope(&SessionId::from(id), &body.hosts, body.reason.as_deref()).await.map_err(rt_err)?;
    Ok((StatusCode::OK, Json(receipt)).into_response())
}

async fn release(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: ReleaseBody = json_body(&body)?;
    let receipt = s.runtime.release(&SessionId::from(id), &body.reason).await.map_err(rt_err)?;
    Ok((StatusCode::ACCEPTED, Json(receipt)).into_response())
}

/// `GET /api/monitor`: the monitor's status. `404` only if the runtime has no monitor handle.
async fn monitor_status(State(s): State<ApiState>) -> Res<Response> {
    match s.runtime.monitor_status() {
        Some(m) => Ok(Json(m).into_response()),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "The runtime has no monitor handle; restart the daemon.".to_string(),
        )),
    }
}

/// `GET /api/missions/{id}/monitor?after=&limit=`: the monitor-log entries about one mission, as `{entries, next_after}`.
async fn monitor_log(State(s): State<ApiState>, Path(id): Path<String>, q: RawQuery) -> Res<Response> {
    let p = params(q)?;
    let after = number(&p, "after")?.unwrap_or(0);
    let limit = clamp_limit(number(&p, "limit")?, MONITOR_LOG_DEFAULT, MONITOR_LOG_MAX);
    let mission = MissionId::from(id);
    let quiet = flag(&p, "quiet")?.unwrap_or(true);
    let page = s.runtime.monitor_log(Some(&mission), after, limit, quiet).map_err(rt_err)?;
    Ok(Json(page).into_response())
}

/// `GET /api/monitor/reviews/{review}/input`: the exact input of a review. No review exists before M6.
async fn monitor_review_input(Path(review): Path<String>) -> Res<Response> {
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        format!(
            "There is no review {review}: the monitor does not run reviews yet (phase M6), so no review input exists."
        ),
    ))
}

async fn census(State(s): State<ApiState>, q: RawQuery) -> Res<Response> {
    let now = params(q)?.get("now").is_some_and(|v| v == "true");
    let view = if now { Some(s.runtime.census_now().await.map_err(rt_err)?) } else { s.runtime.census() };
    Ok(Json(view).into_response())
}

async fn census_kill(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    let killed = s.runtime.census_kill(&SessionId::from(id)).await.map_err(rt_err)?;
    Ok(Json(killed).into_response())
}

async fn stop(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    s.runtime.stop(&SessionId::from(id)).await.map_err(rt_err)?;
    Ok(accepted())
}

async fn resume(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    s.runtime.resume(&SessionId::from(id)).await.map_err(rt_err)?;
    Ok(accepted())
}

async fn compact(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    s.runtime.compact(&SessionId::from(id)).await.map_err(rt_err)?;
    Ok(accepted())
}

async fn archive(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: ArchiveBody = json_body(&body)?;
    s.runtime.archive(&SessionId::from(id), body.archived).await.map_err(rt_err)?;
    Ok(ok_empty())
}

async fn rename(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: RenameBody = json_body(&body)?;
    s.runtime.rename(&SessionId::from(id), &body.title).await.map_err(rt_err)?;
    Ok(ok_empty())
}

async fn set_model(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: ModelBody = json_body(&body)?;
    let receipt = s.runtime.set_session_model(&SessionId::from(id), &body.profile).await.map_err(rt_err)?;
    Ok(Json(receipt).into_response())
}

async fn mission_models(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    let view = s.runtime.mission_models(&SessionId::from(id)).map_err(rt_err)?;
    Ok(Json(view).into_response())
}

async fn set_role_model(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let body: RoleModelBody = json_body(&body)?;
    let receipt = s
        .runtime
        .set_role_model(&SessionId::from(id), &body.role, body.profile.as_deref(), body.now)
        .await
        .map_err(rt_err)?;
    Ok(Json(receipt).into_response())
}

async fn models(State(s): State<ApiState>) -> Json<ModelsView> {
    Json(ModelsView { default_model: s.runtime.default_model(), models: s.runtime.health().await })
}

async fn reload_models(State(s): State<ApiState>) -> Res<Response> {
    let report = s.runtime.reload_models().await.map_err(rt_err)?;
    Ok(Json(report).into_response())
}

async fn window(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    let view = s.runtime.window(&SessionId::from(id)).map_err(rt_err)?;
    Ok(Json(view).into_response())
}

async fn mcp_servers(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    let runtime = s.runtime.clone();
    let views = blocking(move || runtime.mcp_views(&SessionId::from(id)).map_err(rt_err)).await?;
    Ok(Json(views).into_response())
}

async fn mcp_check(State(s): State<ApiState>, Path(server): Path<String>, body: Bytes) -> Res<Response> {
    let body: McpCheckBody = json_body(&body)?;
    if !(body.workspace.starts_with('/') || body.workspace.starts_with('~')) {
        return Err(ApiError::bad_body(format!("workspace must be an absolute path, not \"{}\".", body.workspace)));
    }
    let view = s.runtime.mcp_check(&server, std::path::Path::new(&body.workspace)).await.map_err(rt_err)?;
    Ok(Json(view).into_response())
}

async fn net(State(s): State<ApiState>, Path(id): Path<String>, q: RawQuery) -> Res<Response> {
    let limit = clamp_limit(number(&params(q)?, "limit")?, NET_DEFAULT, NET_MAX);
    let entries = s.runtime.net(&SessionId::from(id), limit).map_err(rt_err)?;
    Ok(Json(entries).into_response())
}

async fn session_exchanges(State(s): State<ApiState>, Path(id): Path<String>, q: RawQuery) -> Res<Response> {
    let q = params(q)?;
    let limit = clamp_limit(number(&q, "limit")?, EXCHANGES_DEFAULT, EXCHANGES_MAX);
    let after = number(&q, "after")?;
    let host = q.get("host").cloned();
    let rt = s.runtime.clone();
    let entries =
        blocking(move || rt.exchanges(&SessionId::from(id), host.as_deref(), after, limit).map_err(rt_err)).await?;
    Ok(Json(entries).into_response())
}

async fn packs(State(s): State<ApiState>) -> Res<Response> {
    let base = s.runtime.packs();
    let packs_dir = s.runtime.paths().packs_dir();
    let detailed = blocking(move || -> Res<Vec<PackDetailView>> {
        let defs = ferret_agent::pack::Packs::load(&packs_dir).or_else(|_| ferret_agent::pack::Packs::builtin()).ok();
        let out = base
            .into_iter()
            .map(|p| {
                let pack_def = defs.as_ref().and_then(|d| d.get(&p.name));
                let roles = p
                    .roles
                    .into_iter()
                    .map(|r| {
                        let rdef = pack_def.and_then(|pd| pd.roles.get(&r.name));
                        let hidden: HashSet<&str> =
                            rdef.map(|rd| rd.hidden_tools.iter().map(String::as_str).collect()).unwrap_or_default();
                        let tools = rdef
                            .map(|rd| rd.tools.iter().filter(|t| !hidden.contains(t.as_str())).cloned().collect())
                            .unwrap_or_default();
                        PackRoleDetailView {
                            role: r,
                            tools,
                            may_spawn: rdef.map(|rd| rd.may_spawn.clone()).unwrap_or_default(),
                            verifier: rdef.and_then(|rd| rd.verifier.clone()),
                            read_only: rdef.is_some_and(|rd| rd.read_only),
                        }
                    })
                    .collect();
                PackDetailView {
                    name: p.name,
                    description: p.description,
                    default_role: p.default_role,
                    intercept: p.intercept,
                    requires_restricted_network: p.requires_restricted_network,
                    roles,
                }
            })
            .collect();
        Ok(out)
    })
    .await?;
    Ok(Json(detailed).into_response())
}

async fn targets(State(s): State<ApiState>) -> Res<Response> {
    let rt = s.runtime.clone();
    Ok(Json(blocking(move || rt.target_list().map_err(rt_err)).await?).into_response())
}

async fn target_show(State(s): State<ApiState>, Path(name): Path<String>) -> Res<Response> {
    let rt = s.runtime.clone();
    Ok(Json(blocking(move || rt.target_show(&name).map_err(rt_err)).await?).into_response())
}

async fn target_create(State(s): State<ApiState>, body: Bytes) -> Res<Response> {
    let body: TargetBody = json_body(&body)?;
    let rt = s.runtime.clone();
    let view = blocking(move || rt.target_create(&body).map_err(rt_err)).await?;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

async fn target_update(State(s): State<ApiState>, Path(name): Path<String>, body: Bytes) -> Res<Response> {
    let body: TargetBody = json_body(&body)?;
    let rt = s.runtime.clone();
    Ok(Json(blocking(move || rt.target_update(&name, &body).map_err(rt_err)).await?).into_response())
}

async fn target_import_scope(
    State(s): State<ApiState>,
    Path(name): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Res<Response> {
    let body = body.map_err(|e| {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "The scope import body is larger than {} MiB. Send a smaller scope file.",
                    SCOPE_IMPORT_MAX_BYTES >> 20
                ),
            )
        } else {
            ApiError::bad_body(e.body_text())
        }
    })?;
    let body: ScopeImportBody = json_body(&body)?;
    let rt = s.runtime.clone();
    let res = blocking(move || {
        rt.target_import_scope(&name, &body.format, &body.payload).map_err(|e| {
            if e.starts_with("There is no") || e.starts_with("No ") {
                ApiError::new(StatusCode::NOT_FOUND, e)
            } else if e.contains("empty")
                || e.contains("unsupported scope format")
                || e.contains("could not auto-detect")
                || e.contains("parse")
                || e.contains("JSON")
                || e.contains("CSV")
                || e.contains("invalid")
            {
                ApiError::new(StatusCode::BAD_REQUEST, e)
            } else {
                ApiError::new(StatusCode::CONFLICT, e)
            }
        })
    })
    .await?;
    Ok(Json(res).into_response())
}

async fn target_graph(State(s): State<ApiState>, Path(name): Path<String>, q: RawQuery) -> Res<Response> {
    let q = params(q)?;
    let rt = s.runtime.clone();
    let view = blocking(move || {
        rt.target_graph(
            &name,
            q.get("status").map(String::as_str),
            q.get("kind").map(String::as_str),
            q.get("under").map(String::as_str),
        )
        .map_err(rt_err)
    })
    .await?;
    Ok(Json(view).into_response())
}

async fn target_exchanges(State(s): State<ApiState>, Path(name): Path<String>, q: RawQuery) -> Res<Response> {
    let q = params(q)?;
    let limit = clamp_limit(number(&q, "limit")?, EXCHANGES_DEFAULT, EXCHANGES_MAX);
    let node = q.get("node").cloned();
    let rt = s.runtime.clone();
    let entries = blocking(move || rt.target_exchanges(&name, node.as_deref(), limit).map_err(rt_err)).await?;
    Ok(Json(entries).into_response())
}

async fn creds_list(State(s): State<ApiState>, Path(name): Path<String>) -> Res<Response> {
    let rt = s.runtime.clone();
    Ok(Json(blocking(move || rt.creds_list(&name).map_err(rt_err)).await?).into_response())
}

async fn creds_post(State(s): State<ApiState>, Path(name): Path<String>, body: Bytes) -> Res<Response> {
    let body: ferret_agent::runtime::CredsBody = json_body(&body)?;
    let given = usize::from(body.record.is_some()) + usize::from(body.stop.is_some()) + usize::from(body.set.is_some());
    if given != 1 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Give exactly one of `record`, `stop` and `set` in the body.".to_string(),
        ));
    }
    let rt = s.runtime.clone();
    if let Some(r) = body.record {
        let started = rt.creds_record_start(&name, r.profile.as_deref().unwrap_or("default")).await.map_err(rt_err)?;
        return Ok(Json(started).into_response());
    }
    if let Some(handle) = body.stop {
        let summary = rt.creds_record_stop(&name, &handle).await.map_err(rt_err)?;
        return Ok(Json(summary).into_response());
    }
    let Some(set) = body.set else {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "Give one of `record`, `stop` and `set`.".to_string()));
    };
    let summary =
        blocking(move || rt.creds_set(&name, set.profile.as_deref().unwrap_or("default"), set.items).map_err(rt_err))
            .await?;
    Ok(Json(summary).into_response())
}

async fn creds_record_lines(
    State(s): State<ApiState>,
    Path((name, handle)): Path<(String, String)>,
    q: RawQuery,
) -> Res<Response> {
    let q = params(q)?;
    let after = number(&q, "after")?.unwrap_or(0);
    let after = usize::try_from(after).unwrap_or(usize::MAX);
    let lines = s.runtime.creds_record_lines(&name, &handle, after).map_err(rt_err)?;
    Ok(Json(lines).into_response())
}

async fn creds_show(State(s): State<ApiState>, Path((name, profile)): Path<(String, String)>) -> Res<Response> {
    let rt = s.runtime.clone();
    Ok(Json(blocking(move || rt.creds_show(&name, &profile).map_err(rt_err)).await?).into_response())
}

async fn creds_remove(State(s): State<ApiState>, Path((name, profile)): Path<(String, String)>) -> Res<Response> {
    let rt = s.runtime.clone();
    blocking(move || rt.creds_remove(&name, &profile).map_err(rt_err)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn missions(State(s): State<ApiState>) -> Response {
    Json(s.runtime.missions()).into_response()
}

async fn ledger(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    let view = s.runtime.ledger(&MissionId::from(id)).map_err(rt_err)?;
    Ok(Json(view).into_response())
}

#[derive(serde::Deserialize, Default)]
struct SarifQuery {
    #[serde(default)]
    repo_uri: Option<String>,
    #[serde(default)]
    repo_name: Option<String>,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    git_ref: Option<String>,
    #[serde(default)]
    sanitize: Option<bool>,
}

async fn mission_sarif(
    State(s): State<ApiState>,
    Path(id): Path<String>,
    q: Result<Query<SarifQuery>, QueryRejection>,
) -> Res<Response> {
    let Query(q) = q.map_err(ApiError::bad_query)?;
    let has_repo = q.repo_uri.is_some()
        || q.repo_name.is_some()
        || q.commit.is_some()
        || q.branch.is_some()
        || q.git_ref.is_some();
    let opts = ferret_core::sarif::SarifOptions {
        repository: has_repo.then_some(ferret_core::sarif::RepositoryContext {
            repository_uri: q.repo_uri,
            repository_full_name: q.repo_name,
            commit_sha: q.commit,
            branch: q.branch,
            git_ref: q.git_ref,
        }),
        sanitize: q.sanitize.unwrap_or(true),
        ..Default::default()
    };
    let doc = s.runtime.sarif(&MissionId::from(id), opts).map_err(rt_err)?;
    let bytes = serde_json::to_vec_pretty(&doc).unwrap_or_else(|_| b"{}".to_vec());
    Ok(([(header::CONTENT_TYPE, HeaderValue::from_static("application/sarif+json; charset=utf-8"))], bytes)
        .into_response())
}

#[derive(serde::Deserialize, Default)]
struct AdvisoryQuery {
    #[serde(default)]
    finding: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    all: Option<bool>,
    #[serde(default)]
    sanitize: Option<bool>,
}

fn safe_attachment_filename(raw: &str) -> String {
    let cleaned: String =
        raw.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
    if cleaned.is_empty() {
        "download".to_string()
    } else {
        cleaned
    }
}

async fn mission_advisory(
    State(s): State<ApiState>,
    Path(id): Path<String>,
    q: Result<Query<AdvisoryQuery>, QueryRejection>,
) -> Res<Response> {
    let Query(q) = q.map_err(ApiError::bad_query)?;
    let fmt =
        crate::render::AdvisoryFormat::parse(q.format.as_deref().unwrap_or("ghsa")).map_err(ApiError::bad_query)?;
    let include_withdrawn = q.all.unwrap_or(false);
    let sanitize = q.sanitize.unwrap_or(true);
    let finding = q.finding;
    let rt = s.runtime.clone();
    let mission_id = MissionId::from(id.clone());
    let opts = ferret_core::advisory::AdvisoryOptions {
        format: fmt,
        finding_id: finding,
        mission_id: Some(mission_id.to_string()),
        include_withdrawn,
        sanitize,
        ..ferret_core::advisory::AdvisoryOptions::default()
    };
    let text = blocking(move || rt.advisory(&mission_id, opts).map_err(rt_err)).await?;
    let mut response = Response::new(Body::from(text));
    let headers = response.headers_mut();
    let (ctype, ext) = match fmt {
        crate::render::AdvisoryFormat::GhsaMarkdown => ("text/markdown; charset=utf-8", "advisory.md"),
        crate::render::AdvisoryFormat::AsfPlain => ("text/plain; charset=utf-8", "advisory.txt"),
    };
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    let fname = format!("{}.{ext}", safe_attachment_filename(&id));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(response)
}

#[derive(serde::Deserialize, Default)]
struct HarExportQuery {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    sanitize: Option<bool>,
}

async fn mission_har_export(
    State(s): State<ApiState>,
    Path(id): Path<String>,
    q: Result<Query<HarExportQuery>, QueryRejection>,
) -> Res<Response> {
    let Query(q) = q.map_err(ApiError::bad_query)?;
    let rt = s.runtime.clone();
    let sanitize = q.sanitize.unwrap_or(true);
    let doc = blocking(move || {
        rt.export_har_with_options(&MissionId::from(id), q.host.as_deref(), q.limit, sanitize).map_err(rt_err)
    })
    .await?;
    let bytes = serde_json::to_vec_pretty(&doc).unwrap_or_else(|_| b"{}".to_vec());
    Ok(([(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"))], bytes).into_response())
}

async fn mission_har_import(State(s): State<ApiState>, Path(id): Path<String>, body: Bytes) -> Res<Response> {
    let rt = s.runtime.clone();
    let res = blocking(move || rt.import_har(&MissionId::from(id), &body).map_err(rt_err)).await?;
    Ok(Json(res).into_response())
}

async fn network_noise(State(s): State<ApiState>) -> Res<Response> {
    let view = s.runtime.noise_status().map_err(rt_err)?;
    Ok(Json(view).into_response())
}

async fn rewrite_list(State(s): State<ApiState>) -> Res<Response> {
    let list = s.runtime.rewrite_list().map_err(rt_err)?;
    Ok(Json(list).into_response())
}

async fn rewrite_create(State(s): State<ApiState>, body: Bytes) -> Res<Response> {
    let rule: ferret_agent::runtime::RewriteRule = json_body(&body)?;
    let created = s.runtime.rewrite_create(rule).map_err(rt_err)?;
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn rewrite_update(State(s): State<ApiState>, Path(id): Path<u64>, body: Bytes) -> Res<Response> {
    let rule: ferret_agent::runtime::RewriteRule = json_body(&body)?;
    let updated = s.runtime.rewrite_update(id, rule).map_err(rt_err)?;
    Ok(Json(updated).into_response())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ToggleBody {
    enabled: bool,
}

async fn rewrite_toggle(State(s): State<ApiState>, Path(id): Path<u64>, body: Bytes) -> Res<Response> {
    let body: ToggleBody = json_body(&body)?;
    let updated = s.runtime.rewrite_toggle(id, body.enabled).map_err(rt_err)?;
    Ok(Json(updated).into_response())
}

async fn rewrite_delete(State(s): State<ApiState>, Path(id): Path<u64>) -> Res<Response> {
    s.runtime.rewrite_delete(id).map_err(rt_err)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn score(State(s): State<ApiState>, Path(id): Path<String>) -> Res<Response> {
    let view = s.runtime.score(&MissionId::from(id)).await.map_err(rt_err)?;
    Ok(Json(view).into_response())
}

async fn inbox(State(s): State<ApiState>) -> Response {
    Json(s.runtime.inbox()).into_response()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerRequest {
    answer: String,
    #[serde(default)]
    request_id: Option<String>,
}

async fn answer(
    State(s): State<ApiState>,
    Path(item_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Res<Response> {
    let body: AnswerRequest = json_body(&body)?;
    let req_id = body.request_id.or_else(|| header_request_id(&headers));
    s.runtime.answer_with_id(&item_id, &body.answer, req_id.as_deref()).await.map_err(rt_err)?;
    Ok(accepted())
}

async fn gc(State(s): State<ApiState>, body: Bytes) -> Res<Response> {
    let body: GcBody = json_body(&body)?;
    let report = s.runtime.gc(body.apply, None).await.map_err(rt_err)?;
    Ok(Json(report).into_response())
}

async fn panic_stop_all(State(s): State<ApiState>, body: Bytes) -> Res<Response> {
    let body: PanicBody =
        if body.iter().all(|b| b.is_ascii_whitespace()) { PanicBody::default() } else { json_body(&body)? };
    let report = s.runtime.panic_stop_all(body.reason).await.map_err(rt_err)?;
    Ok((StatusCode::OK, Json(report)).into_response())
}

async fn shutdown(State(s): State<ApiState>) -> Response {
    s.shutdown.cancel();
    accepted()
}

// ---------------------------------------------------------------------------------------------
// API: stored outputs

async fn blob_meta(State(s): State<ApiState>, Path(handle): Path<String>) -> Res<Json<BlobRef>> {
    let blobs = s.runtime.blobs().clone();
    let meta = blocking(move || {
        let id = resolve_blob(&blobs, &handle)?;
        blobs.meta(&id).map_err(|e| ApiError::unreadable_blob(&handle, e))
    })
    .await?;
    Ok(Json(meta))
}

async fn blob_raw(State(s): State<ApiState>, Path(handle): Path<String>) -> Res<Response> {
    let blobs = s.runtime.blobs().clone();
    let (id, bytes) = blocking(move || {
        let id = resolve_blob(&blobs, &handle)?;
        let bytes = blobs.read_all(&id).map_err(|e| ApiError::unreadable_blob(&handle, e))?;
        Ok((id, bytes))
    })
    .await?;
    let mut response = Response::new(Body::from(bytes));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    let disposition = format!("attachment; filename=\"out-{}\"", id.as_str().chars().take(16).collect::<String>());
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// `GET /api/images/{blob}`: an image blob that a record of some session names in `images`, inline with its mime
/// type; `404` for any other blob (so the route is no way to read arbitrary tool output).
async fn image(State(s): State<ApiState>, Path(blob): Path<String>) -> Res<Response> {
    let rt = s.runtime.clone();
    let blobs = rt.blobs().clone();
    let (image, bytes) = blocking(move || {
        let image = rt
            .image_named(&blob)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "There is no image with that id."))?;
        let bytes = blobs
            .read_all(&ferret_core::BlobId::from(image.blob.clone()))
            .map_err(|e| ApiError::unreadable_blob(&image.blob, e))?;
        Ok((image, bytes))
    })
    .await?;
    let mut response = Response::new(Body::from(bytes));
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&image.mime) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    headers.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("inline"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=31536000, immutable"));
    Ok(response)
}

async fn blob_lines(State(s): State<ApiState>, Path(handle): Path<String>, q: RawQuery) -> Res<Json<LinesView>> {
    let q = params(q)?;
    let start = number(&q, "start")?.unwrap_or(1).max(1);
    let end = number(&q, "end")?
        .unwrap_or_else(|| start.saturating_add(LINES_DEFAULT_END - 1))
        .min(start.saturating_add(LINES_MAX - 1));
    let blobs = s.runtime.blobs().clone();
    let slice = blocking(move || {
        let id = resolve_blob(&blobs, &handle)?;
        blobs.read_lines(&id, start, end).map_err(|e| ApiError::unreadable_blob(&handle, e))
    })
    .await?;
    Ok(Json(LinesView { text: slice.text, first: slice.first, last: slice.last, total: slice.total }))
}

// ---------------------------------------------------------------------------------------------
// API: folders and files (read-only, for the folder picker and the Files panel)

async fn fs_dirs(State(s): State<ApiState>, q: RawQuery) -> Res<Json<DirsView>> {
    let q = params(q)?;
    let path = q.get("path").cloned();
    let paths = s.runtime.paths().clone();
    let view = blocking(move || {
        fsview::list_dirs(&paths, ferret_agent::runtime::user_home().as_deref(), path.as_deref()).map_err(rt_err)
    })
    .await?;
    Ok(Json(view))
}

/// The canonical workspace of session `id` (archived ones too).
fn workspace_of(s: &ApiState, id: &str) -> Res<std::path::PathBuf> {
    let info = known(s, id)?;
    std::fs::canonicalize(&info.meta.workspace).map_err(|e| {
        ApiError::new(
            StatusCode::CONFLICT,
            format!("The workspace {} cannot be read: {e}. Check that the folder still exists.", info.meta.workspace),
        )
    })
}

async fn session_files(State(s): State<ApiState>, Path(id): Path<String>, q: RawQuery) -> Res<Json<FilesView>> {
    let q = params(q)?;
    let rel = q.get("path").cloned().unwrap_or_default();
    let root = workspace_of(&s, &id)?;
    let home = s.runtime.paths().home.clone();
    let view = blocking(move || fsview::list_files(&root, &home, &rel).map_err(rt_err)).await?;
    Ok(Json(view))
}

async fn session_file_lines(
    State(s): State<ApiState>,
    Path(id): Path<String>,
    q: RawQuery,
) -> Res<Json<FileLinesView>> {
    let q = params(q)?;
    let Some(rel) = q.get("path").cloned().filter(|p| !p.trim().is_empty()) else {
        return Err(ApiError::bad_query("path is required: the file's path relative to the workspace"));
    };
    let (start, count) = (number(&q, "start")?, number(&q, "count")?);
    let root = workspace_of(&s, &id)?;
    let home = s.runtime.paths().home.clone();
    let view = blocking(move || fsview::read_file_lines(&root, &home, &rel, start, count).map_err(rt_err)).await?;
    Ok(Json(view))
}

async fn session_file_raw(State(s): State<ApiState>, Path(id): Path<String>, q: RawQuery) -> Res<Response> {
    let q = params(q)?;
    let Some(rel) = q.get("path").cloned().filter(|p| !p.trim().is_empty()) else {
        return Err(ApiError::bad_query("path is required: the file's path relative to the workspace"));
    };
    let root = workspace_of(&s, &id)?;
    let home = s.runtime.paths().home.clone();
    let (name, bytes) = blocking(move || fsview::read_file_raw(&root, &home, &rel).map_err(rt_err)).await?;
    let mut response = Response::new(Body::from(bytes));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let disposition = format!("attachment; filename=\"{}\"", safe_attachment_filename(&name));
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------------------------
// Streams

/// An SSE event whose data line is `data`. JSON allows a carriage return only as whitespace between
/// tokens (a stored line may hold one) and an SSE line cannot hold one, so it is sent as a space.
fn frame(data: String) -> Event {
    let data = if data.contains('\r') { data.replace('\r', " ") } else { data };
    Event::default().data(data)
}

/// One bus event as an SSE event; records carry their seq as the event id.
fn sse_event(event: &BusEvent) -> Option<Event> {
    let out = frame(serde_json::to_string(event).ok()?);
    Some(match event {
        BusEvent::Record { record, .. } => out.id(record.seq.to_string()),
        _ => out,
    })
}

/// A `record` bus event whose record is a stored line, framed as [`sse_event`] frames a record.
#[derive(Serialize)]
#[serde(tag = "type", rename = "record")]
struct StoredRecordEvent<'a> {
    session: &'a SessionId,
    record: &'a RawValue,
}

/// A replayed record as an SSE event: a record read as `Event::Unknown` is sent as its stored line.
fn replayed_event(session: &SessionId, mut stored: StoredRecord) -> Option<Event> {
    let Some(line) = stored_json(&mut stored) else {
        return sse_event(&BusEvent::Record { session: session.clone(), record: Box::new(stored.record) });
    };
    let data = serde_json::to_string(&StoredRecordEvent { session, record: &line }).ok()?;
    Some(frame(data).id(stored.record.seq.to_string()))
}

/// Queue `event`; false when the client has gone.
async fn push(tx: &mpsc::Sender<Event>, event: &BusEvent) -> bool {
    send(tx, sse_event(event)).await
}

/// Queue `event` when there is one; false when the client has gone.
async fn send(tx: &mpsc::Sender<Event>, event: Option<Event>) -> bool {
    match event {
        Some(e) => tx.send(e).await.is_ok(),
        None => true,
    }
}

fn sse_response(rx: mpsc::Receiver<Event>) -> Response {
    let stream =
        futures_util::stream::unfold(
            rx,
            |mut rx| async move { rx.recv().await.map(|e| (Ok::<Event, Infallible>(e), rx)) },
        );
    let mut response =
        Sse::new(stream).keep_alive(KeepAlive::new().interval(KEEP_ALIVE).text("keep-alive")).into_response();
    response.headers_mut().insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

async fn events(State(s): State<ApiState>, q: RawQuery) -> Res<Response> {
    let params = params(q)?;
    let deltas = flag(&params, "deltas")?.unwrap_or(false);
    let desk_guard =
        (params.get("client").map(String::as_str) == Some("ferret-desk")).then(|| s.runtime.register_desk_notifier());
    let bus = s.runtime.subscribe();
    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    tokio::spawn(pump_events(bus, tx, deltas, s.shutdown.clone(), desk_guard));
    Ok(sse_response(rx))
}

async fn pump_events(
    mut bus: broadcast::Receiver<BusEvent>,
    tx: mpsc::Sender<Event>,
    deltas: bool,
    stop: CancellationToken,
    _desk_guard: Option<ferret_agent::runtime::DeskNotifierGuard>,
) {
    loop {
        let next = tokio::select! {
            _ = tx.closed() => return,
            _ = stop.cancelled() => return,
            next = bus.recv() => next,
        };
        let event = match next {
            Ok(BusEvent::Delta { .. }) if !deltas => continue,
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(missed)) => BusEvent::Lagged { missed },
            Err(broadcast::error::RecvError::Closed) => return,
        };
        if !push(&tx, &event).await {
            return;
        }
    }
}

async fn session_stream(
    State(s): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    q: RawQuery,
) -> Res<Response> {
    let q = params(q)?;
    let after: Option<Seq> = match number(&q, "after")? {
        Some(a) => Some(a),
        None => headers.get("last-event-id").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<Seq>().ok()),
    };
    // Subscribe before the log is read: whatever is appended from here on arrives on the bus, and
    // what the log already holds is replayed.
    let bus = s.runtime.subscribe();
    let info = known(&s, &id)?;
    let (tx, rx) = mpsc::channel(STREAM_BUFFER);
    tokio::spawn(pump_session(s.runtime.clone(), info, after, bus, tx, s.shutdown.clone()));
    Ok(sse_response(rx))
}

/// Tracks request ids completed (or ended by a turn/session boundary) during log replay so stale
/// buffered `BusEvent::Delta`s from those requests are never emitted after their records.
#[derive(Default)]
struct ReplayReqs {
    pending: HashSet<String>,
    completed: HashSet<String>,
}

impl ReplayReqs {
    fn note(&mut self, event: &LogEvent) {
        match event {
            LogEvent::ModelRequest(m) if !self.completed.contains(&m.req_id) => {
                self.pending.insert(m.req_id.clone());
            }
            LogEvent::ModelResponse(m) => {
                self.pending.remove(&m.req_id);
                self.completed.insert(m.req_id.clone());
            }
            LogEvent::TurnEnd { .. } | LogEvent::Interrupted { .. } | LogEvent::SessionEnd { .. } => {
                self.completed.extend(self.pending.drain());
            }
            _ => {}
        }
    }
}

/// Send the records after `*after` from the log, page by page, advancing `*after`. False when the
/// stream should end (client gone, or the log cannot be read).
async fn replay(
    runtime: &Runtime,
    id: &SessionId,
    after: &mut Option<Seq>,
    tx: &mpsc::Sender<Event>,
    reqs: &mut ReplayReqs,
) -> bool {
    loop {
        let page = {
            let (runtime, sid, from) = (runtime.clone(), id.clone(), *after);
            match tokio::task::spawn_blocking(move || runtime.stored_records(&sid, from, REPLAY_PAGE)).await {
                Ok(Ok(page)) => page,
                Ok(Err(message)) => {
                    let _ = push(tx, &BusEvent::Error { session: Some(id.clone()), message }).await;
                    return false;
                }
                Err(_) => return false,
            }
        };
        let full = page.len() >= REPLAY_PAGE;
        for stored in page {
            *after = Some(stored.record.seq);
            reqs.note(&stored.record.event);
            if !send(tx, replayed_event(id, stored)).await {
                return false;
            }
        }
        if !full {
            return true;
        }
    }
}

async fn pump_session(
    runtime: Runtime,
    info: SessionInfo,
    mut after: Option<Seq>,
    mut bus: broadcast::Receiver<BusEvent>,
    tx: mpsc::Sender<Event>,
    stop: CancellationToken,
) {
    let id = info.meta.id.clone();
    if !push(&tx, &BusEvent::Status { session: id.clone(), status: info.status.clone() }).await {
        return;
    }
    let mut reqs = ReplayReqs::default();
    if !replay(&runtime, &id, &mut after, &tx, &mut reqs).await {
        return;
    }
    loop {
        let next = tokio::select! {
            _ = tx.closed() => return,
            _ = stop.cancelled() => return,
            next = bus.recv() => next,
        };
        let event = match next {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                if !push(&tx, &BusEvent::Lagged { missed }).await {
                    return;
                }
                // Records among the missed events are still in the log.
                if !replay(&runtime, &id, &mut after, &tx, &mut reqs).await {
                    return;
                }
                if let Some(current) = runtime.session(&id) {
                    if !push(&tx, &BusEvent::Status { session: id.clone(), status: current.status }).await {
                        return;
                    }
                }
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => return,
        };
        let wanted = match &event {
            BusEvent::Record { session, record } if *session == id => {
                if after.is_some_and(|a| record.seq <= a) {
                    false
                } else {
                    after = Some(record.seq);
                    reqs.note(&record.event);
                    true
                }
            }
            BusEvent::Delta { session, req_id, .. } => *session == id && !reqs.completed.contains(req_id),
            BusEvent::Status { session, .. } | BusEvent::Queued { session } => *session == id,
            _ => false,
        };
        if wanted && !push(&tx, &event).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferret_agent::runtime::Delta;
    use ferret_core::config::{Config, ModelProfile, NetworkMode, Paths, SandboxMode};
    use ferret_model::mock::{Action, MockServer, Reply, Script};
    use reqwest::Method;
    use serde_json::{json, Value};
    use std::path::PathBuf;

    const WAIT: Duration = Duration::from_secs(30);

    struct Env {
        dir: tempfile::TempDir,
        _server: MockServer,
        rt: Runtime,
        port: u16,
        token: String,
        http: reqwest::Client,
        shutdown: CancellationToken,
        ws: PathBuf,
        logins: Arc<auth::Logins>,
        signal_health: Arc<SignalHealth>,
        serve: tokio::task::JoinHandle<()>,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            self.serve.abort();
        }
    }

    fn has_tool(body: &Value, name: &str) -> bool {
        body["tools"].as_array().is_some_and(|t| t.iter().any(|x| x["function"]["name"] == name))
    }

    fn last_role(body: &Value) -> String {
        body["messages"]
            .as_array()
            .and_then(|m| m.iter().rev().find(|m| !m["content"].as_str().unwrap_or("").starts_with("<harness-state>")))
            .and_then(|m| m["role"].as_str())
            .unwrap_or("")
            .to_string()
    }

    fn call(name: &str, args: Value) -> Action {
        Action::Reply(Reply::tool(name, args.to_string()))
    }

    fn finish(answer: &str) -> Action {
        call("finish", json!({ "answer": answer }))
    }

    /// `finish` whose reply takes a while to arrive, so records are appended while a client reads.
    fn slow_finish(answer: &str, delay_ms: u64) -> Action {
        Action::Reply(Reply::tool("finish", json!({ "answer": answer }).to_string()).with_delay_ms(delay_ms))
    }

    /// The built-in `core` pack with a lead that cannot `conclude` or `request_scope`, written into `packs` so it
    /// replaces the built-in one. These tests use `finish` only to end a turn; a lead without `conclude` is not held
    /// by the goal-met claim (gate.rs), so `finish` ends the turn as it did before the finish gate asked for a
    /// conclusion. The gate, conclude and scope behaviours are covered where they belong (rtools/terminal.rs,
    /// ledger.rs, gate.rs), on a role that has the tools.
    fn plain_core_pack(packs: &std::path::Path) {
        let core = packs.join("core");
        std::fs::create_dir_all(core.join("roles")).unwrap();
        let toml = include_str!("../../../packs/core/pack.toml")
            .replacen("\"request_scope\", \"conclude\", ", "", 1)
            .replace("\"conclude\", ", "");
        assert!(!toml.contains("\"conclude\""), "the lead's tool list changed shape");
        std::fs::write(core.join("pack.toml"), toml).unwrap();
        std::fs::write(core.join("harness.md"), include_str!("../../../packs/core/harness.md")).unwrap();
        for (name, text) in [
            ("lead", include_str!("../../../packs/core/roles/lead.md")),
            ("worker", include_str!("../../../packs/core/roles/worker.md")),
            ("verifier", include_str!("../../../packs/core/roles/verifier.md")),
            ("chat", include_str!("../../../packs/core/roles/chat.md")),
        ] {
            std::fs::write(core.join("roles").join(format!("{name}.md")), text).unwrap();
        }
    }

    async fn env(script: Script) -> Env {
        env_cfg(script, |_| {}).await
    }

    async fn env_cfg(script: Script, tweak: impl FnOnce(&mut Config)) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let server = MockServer::start(script).await.unwrap();
        let mut config = Config::default();
        config.models.clear();
        config.models.insert(
            "mock".into(),
            ModelProfile {
                base_url: server.base_url(),
                model: "mock".into(),
                context_window: Some(1_000_000),
                retry_window_s: 1,
                retry_max_delay_s: 1,
                stall_timeout_s: 30,
                ..ModelProfile::default()
            },
        );
        config.default_model = "mock".into();
        config.sandbox.mode = SandboxMode::None;
        config.network.mode = NetworkMode::DenyAll;
        config.network.capture_max_exchanges = 0;
        config.agents.verify_finish = false;
        config.tools.kill_grace_s = 1;
        tweak(&mut config);
        let paths = Paths::at(dir.path().join("home"));
        plain_core_pack(&paths.packs_dir());
        let rt = Runtime::start(config, paths).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = "ab".repeat(32);
        let shutdown = CancellationToken::new();
        let logins = Arc::new(auth::Logins::new());
        let auth_limiter = Arc::new(auth::AuthRateLimiter::default());
        let signal_health = Arc::new(SignalHealth::from_config(&rt.config().signal));
        let state = ApiState {
            runtime: rt.clone(),
            token: Arc::new(token.clone()),
            bind: format!("127.0.0.1:{port}"),
            port,
            started_ms: 1_234,
            shutdown: shutdown.clone(),
            logins: logins.clone(),
            auth_limiter,
            signal_health: signal_health.clone(),
        };
        let app = router(state);
        let serve = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        Env { dir, _server: server, rt, port, token, http, shutdown, ws, logins, signal_health, serve }
    }

    async fn json_of(response: reqwest::Response) -> (u16, Value) {
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    impl Env {
        fn url(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{path}", self.port)
        }

        /// A request with the access token.
        fn rq(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
            self.http.request(method, self.url(path)).bearer_auth(&self.token)
        }

        async fn get(&self, path: &str) -> (u16, Value) {
            json_of(self.rq(Method::GET, path).send().await.unwrap()).await
        }

        async fn post(&self, path: &str, body: Value) -> (u16, Value) {
            json_of(self.rq(Method::POST, path).json(&body).send().await.unwrap()).await
        }

        async fn post_text(&self, path: &str, body: &str) -> (u16, Value) {
            json_of(self.rq(Method::POST, path).body(body.to_string()).send().await.unwrap()).await
        }

        async fn create(&self, message: &str) -> String {
            let (status, body) = self.post("/api/sessions", json!({"workspace": self.ws, "message": message})).await;
            assert_eq!(status, 201, "{body}");
            body["id"].as_str().unwrap().to_string()
        }

        async fn records(&self, id: &str) -> Vec<Value> {
            let (status, body) = self.get(&format!("/api/sessions/{id}/records?limit=2000")).await;
            assert_eq!(status, 200, "{body}");
            body["records"].as_array().cloned().unwrap_or_default()
        }

        async fn wait_turn_ends(&self, id: &str, n: usize) {
            let end = tokio::time::Instant::now() + WAIT;
            loop {
                let count = self.records(id).await.iter().filter(|r| r["kind"] == "turn_end").count();
                if count >= n {
                    return;
                }
                assert!(tokio::time::Instant::now() < end, "timed out waiting for turn {n} to end");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        /// The state of the mission's ledger once `done` holds for it.
        async fn ledger_state(&self, mission: &str, what: &str, done: impl Fn(&Value) -> bool) -> Value {
            let end = tokio::time::Instant::now() + WAIT;
            loop {
                let (_, ledger) = self.get(&format!("/api/missions/{mission}/ledger")).await;
                if done(&ledger["state"]) {
                    return ledger["state"].clone();
                }
                assert!(tokio::time::Instant::now() < end, "timed out waiting for {what} in the ledger");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        async fn sse(&self, path: &str, headers: &[(&str, &str)]) -> Sse {
            let mut request = self.rq(Method::GET, path);
            for (k, v) in headers {
                request = request.header(*k, *v);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 200);
            Sse { response, buf: Vec::new() }
        }
    }

    /// A client of a server-sent event stream.
    struct Sse {
        response: reqwest::Response,
        buf: Vec<u8>,
    }

    impl Sse {
        /// The next event: its `id:` and its parsed `data:`. Comments are skipped.
        async fn next(&mut self) -> Option<(Option<String>, Value)> {
            loop {
                let text = String::from_utf8_lossy(&self.buf).into_owned();
                if let Some(at) = text.find("\n\n") {
                    let block = text[..at].to_string();
                    self.buf.drain(..at + 2);
                    let mut id = None;
                    let mut data = String::new();
                    for line in block.lines() {
                        if let Some(v) = line.strip_prefix("id:") {
                            id = Some(v.trim().to_string());
                        } else if let Some(v) = line.strip_prefix("data:") {
                            data.push_str(v.strip_prefix(' ').unwrap_or(v));
                        }
                    }
                    if data.is_empty() {
                        continue;
                    }
                    return Some((id, serde_json::from_str(&data).unwrap()));
                }
                match tokio::time::timeout(WAIT, self.response.chunk()).await {
                    Ok(Ok(Some(chunk))) => self.buf.extend_from_slice(&chunk),
                    Ok(_) => return None,
                    Err(_) => panic!("timed out waiting for the next stream event"),
                }
            }
        }

        /// Events up to and including the first for which `stop` is true.
        async fn until(&mut self, stop: impl Fn(&Value) -> bool) -> Vec<(Option<String>, Value)> {
            let mut out = Vec::new();
            while let Some((id, ev)) = self.next().await {
                let done = stop(&ev);
                out.push((id, ev));
                if done {
                    return out;
                }
            }
            panic!("the stream ended before the awaited event; got {out:?}");
        }
    }

    fn is_turn_end(ev: &Value) -> bool {
        ev["type"] == "record" && ev["record"]["kind"] == "turn_end"
    }

    fn record_seqs(events: &[(Option<String>, Value)]) -> Vec<u64> {
        events
            .iter()
            .filter(|(_, e)| e["type"] == "record")
            .map(|(_, e)| e["record"]["seq"].as_u64().unwrap())
            .collect()
    }

    fn assert_contiguous_from(seqs: &[u64], first: u64) {
        let want: Vec<u64> = (first..first + seqs.len() as u64).collect();
        assert_eq!(seqs, want.as_slice(), "records must arrive once each, in order");
    }

    fn lead_script(child_args: Value) -> Script {
        Script::new(move |body, _| {
            if has_tool(body, "agent_spawn") {
                if last_role(body) == "tool" {
                    finish("lead done")
                } else {
                    call("agent_spawn", child_args.clone())
                }
            } else {
                finish("child report")
            }
        })
    }

    // --- the gates -------------------------------------------------------------------------

    #[tokio::test]
    async fn starting_a_session_with_prior_missions_checks_them() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let (s, first) = e.post("/api/sessions", json!({"workspace": e.ws})).await;
        assert_eq!(s, 201, "{first}");
        let mission = first["mission"].as_str().unwrap().to_string();
        assert!(first.get("prior").is_none());
        let (s, b) = e.post("/api/sessions", json!({"workspace": e.ws, "prior": [mission, "m-nope"]})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no mission m-nope to recall."));
        let many: Vec<String> = (0..9).map(|n| format!("m-{n}")).collect();
        let (s, b) = e.post("/api/sessions", json!({"workspace": e.ws, "prior": many})).await;
        assert_eq!(
            (s, b["error"].as_str().unwrap()),
            (409, "Name at most 8 earlier missions to recall; 9 were named.")
        );
        let (s, b) = e.post("/api/sessions", json!({"workspace": e.ws, "prior": [mission]})).await;
        assert_eq!(s, 201, "{b}");
        assert_eq!(b["prior"], json!([mission]));
        let (s, list) = e.get("/api/sessions").await;
        assert_eq!((s, list.as_array().unwrap().len()), (200, 2));
    }

    #[tokio::test]
    async fn the_gates_run_host_then_origin_then_token() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let anon = |m: Method, p: &str| e.http.request(m, e.url(p));

        // Host first, whatever else is wrong.
        let (s, b) =
            json_of(anon(Method::GET, "/api/status").header("Host", "evil.example").send().await.unwrap()).await;
        assert_eq!(
            (s, b["error"].as_str().unwrap()),
            (403, "This address is not the ferret daemon's own (Host header).")
        );
        let wrong_port = format!("127.0.0.1:{}", e.port.wrapping_add(1));
        let (s, _) = json_of(e.rq(Method::GET, "/api/status").header("Host", wrong_port).send().await.unwrap()).await;
        assert_eq!(s, 403);
        let (s, _) = json_of(
            anon(Method::POST, "/api/shutdown")
                .header("Host", "evil.example")
                .header("Origin", "http://evil.example")
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(s, 403);
        let localhost = format!("localhost:{}", e.port);
        let (s, _) = json_of(e.rq(Method::GET, "/api/status").header("Host", localhost).send().await.unwrap()).await;
        assert_eq!(s, 200);

        // Origin next, for methods that change things; before the token is looked at.
        let (s, b) = json_of(
            anon(Method::POST, "/api/sessions/s-x/stop").header("Origin", "http://evil.example").send().await.unwrap(),
        )
        .await;
        assert_eq!((s, b["error"].as_str().unwrap()), (403, "Requests from other origins are refused."));
        let (s, _) = json_of(
            e.rq(Method::POST, "/api/sessions/s-x/stop").header("Origin", "http://evil.example").send().await.unwrap(),
        )
        .await;
        assert_eq!(s, 403);
        let own = format!("http://127.0.0.1:{}", e.port);
        let (s, b) =
            json_of(e.rq(Method::POST, "/api/sessions/s-x/stop").header("Origin", own).send().await.unwrap()).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no session s-x."));
        // GET is not subject to the Origin check.
        let (s, _) =
            json_of(e.rq(Method::GET, "/api/status").header("Origin", "http://evil.example").send().await.unwrap())
                .await;
        assert_eq!(s, 200);

        // Then the token.
        let message =
            "Missing or wrong access token. Run `ferret open`, or send the token in ~/.ferret/token as a Bearer token.";
        let (s, b) = json_of(anon(Method::GET, "/api/status").send().await.unwrap()).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (401, message));
        let (s, _) = json_of(anon(Method::GET, "/api/status").bearer_auth("nope").send().await.unwrap()).await;
        assert_eq!(s, 401);
        let (s, _) = json_of(anon(Method::POST, "/api/shutdown").send().await.unwrap()).await;
        assert_eq!(s, 401);
        assert!(!e.shutdown.is_cancelled());
        // The header carries it.
        let (s, _) = json_of(anon(Method::GET, "/api/status").bearer_auth(&e.token).send().await.unwrap()).await;
        assert_eq!(s, 200);
        // A cookie, even one carrying the token, is not a credential.
        let pair = format!("ferret_token={}", e.token);
        let (s, _) =
            json_of(anon(Method::GET, "/api/status").header("Cookie", pair.clone()).send().await.unwrap()).await;
        assert_eq!(s, 401);
        let (s, _) = json_of(anon(Method::POST, "/api/shutdown").header("Cookie", pair).send().await.unwrap()).await;
        assert_eq!(s, 401);
        assert!(!e.shutdown.is_cancelled());
        // The page and its scripts need nothing.
        let (s, _) = json_of(anon(Method::GET, "/app.js").send().await.unwrap()).await;
        assert_eq!(s, 200);
    }

    #[tokio::test]
    async fn the_index_redirects_to_a_code_without_a_cookie_and_healthz_needs_nothing() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let anon = |p: &str| e.http.get(e.url(p));

        for path in ["/", "/app.js", "/core.js", "/style.css", "/favicon.svg"] {
            let r = anon(path).send().await.unwrap();
            assert_eq!(r.status(), 200, "{path}");
            assert!(r.headers().get("set-cookie").is_none(), "{path}");
        }
        let r = anon("/").send().await.unwrap();
        assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/html; charset=utf-8"));
        assert_eq!(r.text().await.unwrap(), ui::INDEX_HTML);

        let r = anon(&format!("/?token={}", e.token)).send().await.unwrap();
        assert_eq!(r.status(), 303);
        assert!(r.headers().get("set-cookie").is_none());
        assert_eq!(r.headers()["content-security-policy"], ui::CSP);
        assert_eq!(r.headers()["referrer-policy"], "no-referrer");
        let location = r.headers()["location"].to_str().unwrap().to_string();
        let code = location.strip_prefix("/#code=").unwrap();
        assert!(!location.contains(&e.token));
        // The code in the fragment is a working one.
        let (s, b) =
            json_of(e.http.post(e.url("/api/web-sessions")).json(&json!({ "code": code })).send().await.unwrap()).await;
        assert_eq!(s, 200, "{b}");

        let r = anon("/?token=wrong").send().await.unwrap();
        assert_eq!(r.status(), 401);
        assert!(r.headers().get("set-cookie").is_none());
        assert_eq!(r.text().await.unwrap(), "Open the UI with `ferret open` (it carries the access token).");
        let r = anon(&format!("/?token={}", "0".repeat(64))).send().await.unwrap();
        assert_eq!(r.status(), 401);

        let r = anon("/healthz").send().await.unwrap();
        assert_eq!((r.status().as_u16(), r.text().await.unwrap()), (200, "ok".to_string()));
    }

    #[tokio::test]
    async fn healthz_with_a_nonce_proves_the_token_without_authentication() {
        use hmac::{Hmac, KeyInit, Mac};
        let e = env(Script::new(|_, _| finish("x"))).await;
        let nonce = "ab12".repeat(8);
        let r = e.http.get(e.url(&format!("/healthz?nonce={nonce}"))).send().await.unwrap();
        let (s, b) = json_of(r).await;
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(e.token.as_bytes()).unwrap();
        mac.update(format!("ferret-healthz-v1:{nonce}").as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        assert_eq!((s, b["ok"].clone(), b["proof"].as_str().unwrap()), (200, json!(true), expected.as_str()));
        // The longest nonce is fine; a different nonce gives a different proof.
        let long = "F".repeat(128);
        let (s, b2) = json_of(e.http.get(e.url(&format!("/healthz?nonce={long}"))).send().await.unwrap()).await;
        assert_eq!(s, 200);
        assert_ne!(b2["proof"], b["proof"]);
        for bad in ["", "abc", &"a".repeat(31), &"a".repeat(129), &format!("{}g", "a".repeat(40))] {
            let r = e.http.get(e.url(&format!("/healthz?nonce={bad}"))).send().await.unwrap();
            assert_eq!(r.status(), 400, "nonce {bad:?}");
        }
        let r = e.http.get(e.url("/healthz")).send().await.unwrap();
        assert_eq!((r.status().as_u16(), r.text().await.unwrap()), (200, "ok".to_string()));
    }

    #[tokio::test]
    async fn the_index_expires_the_token_cookie_of_an_older_daemon_and_nothing_else_sets_one() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let stale = format!("theme=dark; ferret_token={}", e.token);
        let with_cookie = |p: &str| e.http.get(e.url(p)).header("Cookie", stale.clone());

        // The page tells the browser to drop it: same name and path, no value, already expired.
        let r = with_cookie("/").send().await.unwrap();
        assert_eq!(r.status(), 200);
        let set: Vec<&str> = r.headers().get_all("set-cookie").iter().map(|v| v.to_str().unwrap()).collect();
        assert_eq!(set, ["ferret_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"]);
        assert_eq!(r.text().await.unwrap(), ui::INDEX_HTML);

        // Nothing is sent to a browser that does not hold it.
        let r = e.http.get(e.url("/")).header("Cookie", "theme=dark; ferret_tokens=1").send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert!(r.headers().get("set-cookie").is_none());

        // Only the page does it: not the redirect, the refusals, the assets or the API, and the
        // cookie opens nothing.
        let redirect = format!("/?token={}", e.token);
        for (path, status) in
            [(redirect.as_str(), 303u16), ("/?token=wrong", 401), ("/app.js", 200), ("/api/status", 401)]
        {
            let r = with_cookie(path).send().await.unwrap();
            assert_eq!(r.status(), status, "{path}");
            assert!(r.headers().get("set-cookie").is_none(), "{path}");
        }
        let r = with_cookie("/api/status").bearer_auth(&e.token).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert!(r.headers().get("set-cookie").is_none());
    }

    #[tokio::test]
    async fn login_codes_are_minted_once_exchanged_once_and_expire() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let exchange = |code: String| {
            let req = e.http.post(e.url("/api/web-sessions")).json(&json!({ "code": code }));
            async move { json_of(req.send().await.unwrap()).await }
        };
        let message =
            "Missing or wrong access token. Run `ferret open`, or send the token in ~/.ferret/token as a Bearer token.";

        // Minting needs the API token.
        let (s, _) = json_of(e.http.post(e.url("/api/login-codes")).send().await.unwrap()).await;
        assert_eq!(s, 401);
        let (s, b) = e.post("/api/login-codes", json!({})).await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["expires_in_s"], 60);
        let code = b["code"].as_str().unwrap().to_string();

        // The code is exchanged once.
        let (s, b) = exchange(code.clone()).await;
        assert_eq!(s, 200, "{b}");
        let secret = b["secret"].as_str().unwrap().to_string();
        let (s, b) = exchange(code).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (401, message));
        let (s, b) = exchange("0".repeat(32)).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (401, message));
        // A body with a field the exchange does not know is refused as malformed, as for the other routes, and
        // does not spend the code.
        let (s, b) = e.post("/api/login-codes", json!({})).await;
        let fresh = b["code"].as_str().unwrap().to_string();
        let req = e.http.post(e.url("/api/web-sessions")).json(&json!({ "code": fresh, "extra": 1 }));
        let (s_extra, _) = json_of(req.send().await.unwrap()).await;
        assert_eq!((s, s_extra), (200, 400));
        let (s, _) = exchange(fresh).await;
        assert_eq!(s, 200);

        // The secret opens the API but cannot mint codes.
        let as_web = |m: Method, p: &str| e.http.request(m, e.url(p)).bearer_auth(&secret);
        let (s, _) = json_of(as_web(Method::GET, "/api/status").send().await.unwrap()).await;
        assert_eq!(s, 200);
        let (s, _) = json_of(as_web(Method::POST, "/api/login-codes").send().await.unwrap()).await;
        assert_eq!(s, 401);

        // An expired code is refused.
        let old = std::time::Instant::now().checked_sub(auth::CODE_TTL + Duration::from_secs(1)).unwrap();
        let (s, b) = exchange(e.logins.mint_code_at(old)).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (401, message));

        // The exchange still has the Host and Origin checks.
        let code = e.logins.mint_code();
        let r = e
            .http
            .post(e.url("/api/web-sessions"))
            .header("Origin", "http://evil.example")
            .json(&json!({ "code": code }));
        assert_eq!(json_of(r.send().await.unwrap()).await.0, 403);
        let r = e.http.post(e.url("/api/web-sessions")).header("Host", "evil.example").json(&json!({ "code": code }));
        assert_eq!(json_of(r.send().await.unwrap()).await.0, 403);
        assert_eq!(exchange(code).await.0, 200);
    }

    #[tokio::test]
    async fn outstanding_codes_and_sessions_are_bounded() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let exchange = |code: String| {
            let req = e.http.post(e.url("/api/web-sessions")).json(&json!({ "code": code }));
            async move { json_of(req.send().await.unwrap()).await }
        };
        let mut codes = Vec::new();
        for _ in 0..=auth::MAX_CODES {
            codes.push(e.post("/api/login-codes", json!({})).await.1["code"].as_str().unwrap().to_string());
        }
        assert_eq!(exchange(codes[0].clone()).await.0, 401, "the oldest code was dropped");
        let mut secrets = Vec::new();
        for code in &codes[1..] {
            let (s, b) = exchange(code.clone()).await;
            assert_eq!(s, 200);
            secrets.push(b["secret"].as_str().unwrap().to_string());
        }
        for _ in 0..auth::MAX_SESSIONS {
            let (_, b) = exchange(e.logins.mint_code()).await;
            secrets.push(b["secret"].as_str().unwrap().to_string());
        }
        let status = |secret: &str| e.http.get(e.url("/api/status")).bearer_auth(secret).send();
        assert_eq!(status(&secrets[0]).await.unwrap().status(), 401, "the oldest session was dropped");
        assert_eq!(status(secrets.last().unwrap()).await.unwrap().status(), 200);
    }

    #[tokio::test]
    async fn ui_files_carry_the_csp_and_every_response_is_sealed() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        for (path, content_type, body) in [
            ("/", "text/html; charset=utf-8", ui::INDEX_HTML),
            ("/app.js", "text/javascript; charset=utf-8", ui::APP_JS),
            ("/core.js", "text/javascript; charset=utf-8", ui::CORE_JS),
            ("/style.css", "text/css; charset=utf-8", ui::STYLE_CSS),
            ("/favicon.svg", "image/svg+xml", ui::FAVICON_SVG),
        ] {
            let r = e.rq(Method::GET, path).send().await.unwrap();
            assert_eq!(r.status(), 200, "{path}");
            assert_eq!(r.headers()["content-type"], content_type, "{path}");
            assert_eq!(r.headers()["content-security-policy"], ui::CSP, "{path}");
            assert_eq!(r.headers()["referrer-policy"], "no-referrer", "{path}");
            assert_eq!(r.text().await.unwrap(), body, "{path}");
        }
        let unauthorized = e.http.get(e.url("/?token=wrong")).send().await.unwrap();
        assert_eq!(unauthorized.status(), 401);
        assert_eq!(unauthorized.headers()["content-security-policy"], ui::CSP);
        assert_eq!(unauthorized.headers()["referrer-policy"], "no-referrer");

        let wrong_method = e.rq(Method::DELETE, "/api/status").send().await.unwrap();
        let responses = [
            e.rq(Method::GET, "/api/status").send().await.unwrap(),
            e.http.get(e.url("/api/status")).send().await.unwrap(),
            e.http.get(e.url("/api/status")).header("Host", "evil.example").send().await.unwrap(),
            e.rq(Method::GET, "/api/nothing-here").send().await.unwrap(),
            e.rq(Method::GET, "/api/sessions/s-nope").send().await.unwrap(),
            e.http.get(e.url("/healthz")).send().await.unwrap(),
            e.rq(Method::GET, "/app.js").send().await.unwrap(),
            e.http.get(e.url("/")).send().await.unwrap(),
            wrong_method,
        ];
        let statuses: Vec<u16> = responses.iter().map(|r| r.status().as_u16()).collect();
        assert_eq!(statuses, vec![200, 401, 403, 404, 404, 200, 200, 200, 405]);
        for r in responses {
            assert_eq!(r.headers()["cache-control"], "no-store");
            assert_eq!(r.headers()["x-content-type-options"], "nosniff");
            if r.status() != 200 && r.url().path() != "/" {
                let (_, b) = json_of(r).await;
                assert!(b["error"].is_string(), "{b}");
            }
        }
    }

    // --- sessions ----------------------------------------------------------------------------

    #[tokio::test]
    async fn a_session_is_created_listed_paged_and_described() {
        let e = env(Script::new(|_, _| finish("all good"))).await;
        let id = e.create("do the thing").await;
        e.wait_turn_ends(&id, 1).await;

        let (s, list) = e.get("/api/sessions").await;
        assert_eq!(s, 200);
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["id"], id.as_str());
        assert_eq!(list[0]["title"], "do the thing");

        // Paging with limit=2 reaches every record once.
        let all = e.records(&id).await;
        assert!(all.len() > 4);
        let mut seen: Vec<Value> = Vec::new();
        let mut after: Option<u64> = None;
        let mut pages = 0;
        loop {
            let path = match after {
                Some(a) => format!("/api/sessions/{id}/records?limit=2&after={a}"),
                None => format!("/api/sessions/{id}/records?limit=2"),
            };
            let (s, page) = e.get(&path).await;
            assert_eq!(s, 200);
            let records = page["records"].as_array().unwrap().clone();
            assert!(records.len() <= 2);
            if records.len() == 2 {
                assert_eq!(page["next_after"], records[1]["seq"]);
            } else {
                assert!(page["next_after"].is_null());
            }
            seen.extend(records);
            pages += 1;
            assert!(pages < 100);
            match page["next_after"].as_u64() {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        assert_eq!(seen, all);
        assert_eq!(all[0]["seq"], 0);

        // Paging backward: `before` gives the records before a seq, oldest first, and `prev_before` goes on.
        let last = all.last().unwrap()["seq"].as_u64().unwrap();
        let (s, page) = e.get(&format!("/api/sessions/{id}/records?limit=3&before={}", last + 1)).await;
        assert_eq!(s, 200);
        let got = page["records"].as_array().unwrap().clone();
        assert_eq!(got, all[all.len() - 3..].to_vec());
        assert_eq!(page["prev_before"].as_u64(), Some(last + 1 - 3));
        let mut back: Vec<Value> = got;
        let mut before = page["prev_before"].as_u64();
        while let Some(b) = before {
            let (_, page) = e.get(&format!("/api/sessions/{id}/records?limit=3&before={b}")).await;
            let mut older = page["records"].as_array().unwrap().clone();
            older.extend(back);
            back = older;
            before = page["prev_before"].as_u64();
        }
        assert_eq!(back, all);
        let (s, b) = e.get(&format!("/api/sessions/{id}/records?before=3&after=1")).await;
        assert_eq!(s, 400, "{b}");
        assert_eq!(all[0]["kind"], "session_start");

        let (s, w) = e.get(&format!("/api/sessions/{id}/window")).await;
        assert_eq!(s, 200);
        assert!(w["est_tokens"].as_u64().unwrap() > 0 && !w["items"].as_array().unwrap().is_empty());
        // The additive fields: the parts of the request add up to its total, the fold bounds are given.
        let parts = w["breakdown"]["segments"].as_array().unwrap();
        assert_eq!(parts.len(), 15);
        assert_eq!(parts.iter().map(|p| p["tokens"].as_u64().unwrap()).sum::<u64>(), w["breakdown"]["total_tokens"]);
        assert!(w["fold_at"].as_u64().unwrap() > 0);
        assert!(w.get("measured_now").is_some() && w.get("last_request").is_some());

        let (s, net) = e.get(&format!("/api/sessions/{id}/net?limit=5")).await;
        assert_eq!((s, net), (200, json!([])));

        let (s, detail) = e.get(&format!("/api/sessions/{id}")).await;
        assert_eq!(s, 200);
        assert_eq!(detail["id"], id.as_str());
        assert_eq!(detail["children"], json!([]));
        assert_eq!(detail["last_seq"].as_u64(), Some(last));

        // Tail-clamped backward reads: JS Number.MAX_SAFE_INTEGER and u64::MAX return the tail records.
        for huge in [9_007_199_254_740_991u64, u64::MAX] {
            let (s, page) = e.get(&format!("/api/sessions/{id}/records?limit=3&before={huge}")).await;
            assert_eq!(s, 200);
            assert_eq!(page["records"].as_array().unwrap().clone(), all[all.len() - 3..].to_vec());
            assert_eq!(page["prev_before"].as_u64(), Some(last + 1 - 3));
        }
        let (s, full_tail) = e.get(&format!("/api/sessions/{id}/records?limit=1000&before=9007199254740991")).await;
        assert_eq!(s, 200);
        assert_eq!(full_tail["records"].as_array().unwrap().clone(), all);
        assert!(full_tail["prev_before"].is_null());

        // `/api/status` exposes `default_model`, restart identity (`pid`/`started_ms`), and live Signal health.
        let (s, st) = e.get("/api/status").await;
        assert_eq!(s, 200);
        assert_eq!(st["default_model"], "mock");
        assert!(st["pid"].as_u64().unwrap_or(0) > 0);
        assert_eq!(st["started_ms"], 1_234);
        assert!(st.get("signal").is_none(), "disabled signal should be omitted: {st}");

        e.signal_health.update(|v| {
            v.enabled = true;
            v.account = "+15550100".into();
            v.recipient = "+15550199".into();
        });
        e.signal_health.set_connected(true);
        e.signal_health.record_event(10_001);
        e.signal_health.record_send_ok(10_002);
        e.signal_health.add_dropped_events(3);
        e.signal_health.set_pending_sends(2);
        e.signal_health.set_muted_until(Some(99_999));
        e.signal_health.record_error("temporary disconnect");
        let (s, st_sig) = e.get("/api/status").await;
        assert_eq!(s, 200);
        assert_eq!(st_sig["signal"]["enabled"], true);
        assert_eq!(st_sig["signal"]["connected"], true);
        assert_eq!(st_sig["signal"]["account"], "+15550100");
        assert_eq!(st_sig["signal"]["recipient"], "+15550199");
        assert_eq!(st_sig["signal"]["last_event_ms"], 10_001);
        assert_eq!(st_sig["signal"]["last_send_ms"], 10_002);
        assert_eq!(st_sig["signal"]["last_error"], "temporary disconnect");
        assert_eq!(st_sig["signal"]["dropped_events"], 3);
        assert_eq!(st_sig["signal"]["pending_sends"], 2);
        assert_eq!(st_sig["signal"]["muted_until_ms"], 99_999);

        let (s, missions) = e.get("/api/missions").await;
        assert_eq!(s, 200);
        let mission = missions[0]["id"].as_str().unwrap().to_string();
        assert_eq!(missions[0]["root"], id.as_str());
        let (s, ledger) = e.get(&format!("/api/missions/{mission}/ledger")).await;
        assert_eq!(s, 200, "{ledger}");
        assert!(ledger["markdown"].is_string());
        let (s, b) = e.get("/api/missions/m-nope/ledger").await;
        assert_eq!(s, 404, "{b}");
        let (s, sarif) = e.get(&format!("/api/missions/{mission}/sarif?repo_name=acme/app&commit=deadbeef")).await;
        assert_eq!(s, 200, "{sarif}");
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "Ferret");
        assert_eq!(sarif["runs"][0]["automationDetails"]["id"], "ferret/acme/app");
        let (s, b) = e.get("/api/missions/m-nope/sarif").await;
        assert_eq!(s, 404, "{b}");

        // HAR 1.2 export + import (with idempotent re-import)
        let har_payload = json!({
            "log": {
                "version": "1.2",
                "entries": [{
                    "startedDateTime": "2026-11-27T14:00:00Z",
                    "time": 12.0,
                    "request": { "method": "GET", "url": "https://app.example.test/api/v1?id=1", "httpVersion": "HTTP/1.1", "headers": [] },
                    "response": { "status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [], "content": { "text": "ok" } }
                }]
            }
        });
        let (s, imp1) = e.post(&format!("/api/missions/{mission}/har"), har_payload.clone()).await;
        assert_eq!(s, 200, "{imp1}");
        assert_eq!(imp1["imported"], 1);
        let (s, imp2) = e.post(&format!("/api/missions/{mission}/har"), har_payload).await;
        assert_eq!(s, 200, "{imp2}");
        assert_eq!(imp2["imported"], 0);
        assert_eq!(imp2["skipped"], 1);
        let (s, exported) = e.get(&format!("/api/missions/{mission}/har?host=app.example.test")).await;
        assert_eq!(s, 200, "{exported}");
        assert_eq!(exported["log"]["version"], "1.2");
        assert_eq!(exported["log"]["entries"].as_array().unwrap().len(), 1);

        // Noise governor status
        let (s, noise) = e.get("/api/network/noise").await;
        assert_eq!(s, 200, "{noise}");
        assert_eq!(noise["profile"], "off");

        // Operator-only rewrite rules CRUD + sensitive value masking
        let (s, created) = e
            .post(
                "/api/traffic/rewrite-rules",
                json!({
                    "name": "inject token",
                    "enabled": true,
                    "phase": "request",
                    "priority": 10,
                    "matchers": { "host": "app.example.test" },
                    "actions": [{ "type": "set_header", "name": "X-Api-Key", "value": "topsecret", "sensitive": true }]
                }),
            )
            .await;
        assert_eq!(s, 201, "{created}");
        assert_eq!(created["enabled"], false);
        assert!(created["actions"][0].get("value").is_none(), "{created}");
        assert_eq!(created["actions"][0]["value_set"], true);
        let rule_id = created["id"].as_u64().unwrap();
        let (s, toggled) =
            e.post(&format!("/api/traffic/rewrite-rules/{rule_id}/toggle"), json!({"enabled": true})).await;
        assert_eq!(s, 200, "{toggled}");
        assert_eq!(toggled["enabled"], true);
        let (s, list) = e.get("/api/traffic/rewrite-rules").await;
        assert_eq!(s, 200, "{list}");
        assert_eq!(list.as_array().unwrap().len(), 1);
        let s = e
            .http
            .delete(format!("http://127.0.0.1:{}/api/traffic/rewrite-rules/{rule_id}", e.port))
            .bearer_auth(&e.token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert_eq!(s, 204);

        let (s, score) = e.get(&format!("/api/missions/{mission}/score")).await;
        assert_eq!(s, 200, "{score}");
        assert_eq!(score["mission"], mission.as_str());
        assert_eq!(score["sessions"][0]["session"], id.as_str());
        assert!(score["sessions"][0]["card"]["steps"].is_u64() && score["total"]["calls"].is_u64(), "{score}");
        let (s, b) = e.get("/api/missions/m-nope/score").await;
        assert_eq!((s, b), (404, json!({"error": "There is no mission m-nope."})));

        let end = tokio::time::Instant::now() + WAIT;
        let status = loop {
            let (s, status) = e.get("/api/status").await;
            assert_eq!(s, 200);
            if status["sessions_running"] == 0 || tokio::time::Instant::now() > end {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(status["sessions_total"], 1);
        assert_eq!(status["sessions_running"], 0);
        assert_eq!(status["inbox_open"], 1);
        // The test runtime has no sandbox, so commands are not confined: egress is unbounded, and says why.
        assert_eq!(status["egress"]["level"], "unbounded");
        assert!(status["egress"]["reasons"][0].as_str().unwrap().contains("sandbox.mode"), "{status}");
        assert_eq!(status["egress"]["probe_problem"], true);
        assert_eq!(status["bind"], format!("127.0.0.1:{}", e.port).as_str());
        assert_eq!(status["started_ms"], 1_234);
        assert_eq!(status["pid"], std::process::id());
        assert_eq!(status["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(status["home"], e.dir.path().join("home").display().to_string().as_str());
        assert_eq!(status["proxy_port"], e.rt.proxy_port());
        assert_eq!(status["models"].as_array().unwrap().len(), 1);
        assert_eq!(status["models"][0]["profile"], "mock");
        assert!(status["sessions_active"].as_u64().unwrap() <= 1);
        // The volume of the ferret home, read now.
        let disk = &status["disk"];
        let (free, total) = (disk["free_bytes"].as_u64().unwrap(), disk["total_bytes"].as_u64().unwrap());
        assert!(total > 0 && free <= total, "{status}");
    }

    #[test]
    fn disk_space_reads_the_volume_and_is_none_for_a_path_that_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let here = disk_space(dir.path()).unwrap();
        assert!(here.total_bytes > 0 && here.free_bytes <= here.total_bytes, "{here:?}");
        assert_eq!(disk_space(&dir.path().join("missing")), None);
        assert_eq!(disk_space(std::path::Path::new("bad\0path")), None);
    }

    #[tokio::test]
    async fn a_detail_lists_the_children_a_spawn_made() {
        let e = env(lead_script(json!({"question": "CHILDMARK find it"}))).await;
        let id = e.create("go").await;
        e.wait_turn_ends(&id, 1).await;
        let (s, detail) = e.get(&format!("/api/sessions/{id}")).await;
        assert_eq!(s, 200);
        let children = detail["children"].as_array().unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0]["parent"], id.as_str());
        let child = children[0]["id"].as_str().unwrap().to_string();

        // Only a mission's lead takes messages, resumes and is archived.
        let (s, b) = e.post(&format!("/api/sessions/{child}/messages"), json!({"text": "hi"})).await;
        assert_eq!(s, 409);
        assert!(b["error"].as_str().unwrap().starts_with("Messages go to the lead session"), "{b}");
        let (s, _) = e.post(&format!("/api/sessions/{child}/resume"), json!({})).await;
        assert_eq!(s, 409);
        let (s, _) = e.post(&format!("/api/sessions/{child}/archive"), json!({"archived": true})).await;
        assert_eq!(s, 409);
    }

    #[tokio::test]
    async fn rule_routes_record_for_the_lead_refuse_bad_input_and_the_ledger_route_checks_its_id() {
        let e = env(lead_script(json!({"question": "CHILDMARK find it"}))).await;
        let id = e.create("go").await;
        e.wait_turn_ends(&id, 1).await;
        // Once the runtime has seen the lead's turn end, a receipt says the lead took the input at once.
        let end = tokio::time::Instant::now() + WAIT;
        let detail = loop {
            let (_, detail) = e.get(&format!("/api/sessions/{id}")).await;
            if detail["status"]["phase"] == "idle" {
                break detail;
            }
            assert!(tokio::time::Instant::now() < end, "timed out waiting for the lead to be idle");
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        let child = detail["children"][0]["id"].as_str().unwrap().to_string();
        let (_, missions) = e.get("/api/missions").await;
        let mission = missions[0]["id"].as_str().unwrap().to_string();
        // What every accepted request answers: the lead it went to, whatever session was named.
        let receipt = |stock: Value| json!({"lead": id, "queued": false, "ledger": true, "stock": stock});

        let (s, b) = e.post(&format!("/api/sessions/{child}/rules"), json!({"text": " no prod\n"})).await;
        assert_eq!((s, b), (202, receipt(Value::Null)));
        let state = e.ledger_state(&mission, "the rule", |s| s["constraints"].get(0).is_some()).await;
        assert_eq!(state["constraints"][0]["text"], "no prod");
        let rule_id = state["constraints"][0]["id"].as_str().unwrap().to_string();

        // The scope of an approval and the reason of a withdrawal may be left out, as the command
        // line and the page do: both are recorded all the same.
        let (s, b) =
            e.post(&format!("/api/sessions/{id}/approvals"), json!({"text": "ship it", "scope": "staging"})).await;
        assert_eq!((s, b), (202, receipt(Value::Null)));
        let (s, b) = e.post(&format!("/api/sessions/{id}/approvals"), json!({"text": "run the tests"})).await;
        assert_eq!((s, b), (202, receipt(json!("only what the approval says"))));
        let two = |s: &Value| s["approvals"].as_array().is_some_and(|a| a.len() == 2);
        let approvals = e.ledger_state(&mission, "the approvals", two).await["approvals"].clone();
        assert_eq!((&approvals[0]["text"], &approvals[0]["scope"]), (&json!("ship it"), &json!("staging")));
        assert_eq!(approvals[1]["id"], "a2");
        assert_eq!(approvals[1]["text"], "run the tests");
        assert_eq!(approvals[1]["scope"], "only what the approval says");

        let withdraw = format!("/api/sessions/{id}/rules/{rule_id}/withdraw");
        let (s, b) = e.post(&withdraw, json!({"reason": "done"})).await;
        assert_eq!((s, b), (202, receipt(Value::Null)));
        let state = e.ledger_state(&mission, "the withdrawal", |s| !s["constraints"][0]["retired"].is_null()).await;
        assert_eq!(state["constraints"][0]["retired"], "done");
        let (s, b) = e.post(&format!("/api/sessions/{child}/rules"), json!({"text": "ask first"})).await;
        assert_eq!((s, b), (202, receipt(Value::Null)));
        e.ledger_state(&mission, "the second rule", |s| s["constraints"].get(1).is_some()).await;
        let (s, b) = e.post(&format!("/api/sessions/{child}/rules/k2/withdraw"), json!({})).await;
        assert_eq!((s, b), (202, receipt(json!("no reason given"))));
        let retired = |s: &Value| !s["constraints"][1]["retired"].is_null();
        let state = e.ledger_state(&mission, "the second withdrawal", retired).await;
        assert_eq!(state["constraints"][1]["retired"], "no reason given");

        // A withdrawal that would change nothing is refused rather than accepted and dropped.
        let (s, b) = e.post(&withdraw, json!({})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (409, "Rule k1 is already withdrawn."));
        let (s, b) = e.post(&format!("/api/sessions/{id}/rules/k9/withdraw"), json!({"reason": "typo"})).await;
        let none = "There is no rule k9 in this mission; it has no rules in force.";
        assert_eq!((s, b["error"].as_str().unwrap()), (404, none));

        let (s, b) = e.post(&format!("/api/sessions/{id}/rules"), json!({"text": "  "})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (409, "Write the rule to set."));
        let (s, b) = e.post(&format!("/api/sessions/{id}/approvals"), json!({"text": ""})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (409, "Write what is approved."));
        let (s, b) = e.post("/api/sessions/s-nope/rules", json!({"text": "x"})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no session s-nope."));
        let (s, _) = e.post("/api/sessions/s-nope/rules/k1/withdraw", json!({})).await;
        assert_eq!(s, 404);
        let (s, _) = e.post(&format!("/api/sessions/{id}/rules"), json!({"text": "x", "extra": 1})).await;
        assert_eq!(s, 400);

        // A mission whose lead keeps no ledger: the receipt says the rule is a note only, and a
        // withdrawal by id is refused with what to do instead.
        let (s, chat) = e.post("/api/sessions", json!({"workspace": e.ws, "role": "chat"})).await;
        assert_eq!(s, 201, "{chat}");
        let chat = chat["id"].as_str().unwrap().to_string();
        let (s, b) = e.post(&format!("/api/sessions/{chat}/rules"), json!({"text": "no prod"})).await;
        assert_eq!((s, b), (202, json!({"lead": chat, "queued": false, "ledger": false, "stock": null})));
        let (s, b) = e.post(&format!("/api/sessions/{chat}/rules/k1/withdraw"), json!({})).await;
        assert_eq!(s, 404, "{b}");
        assert!(
            b["error"].as_str().unwrap().ends_with("Tell the lead in a message that the rule no longer applies."),
            "{b}"
        );

        for bad in ["..%2F..%2Fetc", "..%2Fsessions%2Fx", "m-nope"] {
            let (s, b) = e.get(&format!("/api/missions/{bad}/ledger")).await;
            assert_eq!(s, 404, "{bad}: {b}");
            assert!(b["error"].as_str().unwrap().starts_with("There is no mission"), "{b}");
        }
    }

    #[tokio::test]
    async fn the_monitor_routes_show_the_shadow_monitor_and_its_log() {
        let e = env(lead_script(json!({"question": "CHILDMARK find it"}))).await;
        let id = e.create("go").await;
        e.wait_turn_ends(&id, 1).await;
        let monitor = e.rt.monitor().expect("the monitor is on by default");
        monitor.pump_now(true);
        let (s, b) = e.get("/api/monitor").await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(
            (b["state"].clone(), b["mode"].clone(), b["enabled"].clone()),
            (json!("shadow"), json!("shadow"), json!(true))
        );
        assert!(b["sources"].as_u64().unwrap_or(0) >= 1, "{b}");
        assert_eq!(b["tripwires"].as_array().map(Vec::len), Some(28));
        assert!(b["counts"]["records"].as_u64().unwrap_or(0) > 0, "{b}");
        let (s, st) = e.get("/api/status").await;
        assert_eq!((s, st["monitor"]["state"].clone()), (200, json!("shadow")));
        // The log of a mission: nothing was found about an honest session, so the page is empty and complete.
        let (_, detail) = e.get(&format!("/api/sessions/{id}")).await;
        let mission = detail["session"]["mission"].as_str().unwrap_or("").to_string();
        let (s, b) = e.get(&format!("/api/missions/{mission}/monitor?limit=10")).await;
        assert_eq!(s, 200, "{b}");
        assert_eq!((b["entries"].clone(), b["next_after"].clone()), (json!([]), json!(null)));
        let (s, b) = e.get(&format!("/api/missions/{mission}/monitor?limit=x")).await;
        assert_eq!(s, 400, "{b}");
        let (s, b) = e.get("/api/monitor/reviews/r-1/input").await;
        assert_eq!(s, 404, "{b}");
        assert!(b["error"].as_str().unwrap_or("").contains("M6"), "{b}");
    }

    #[tokio::test]
    async fn the_census_routes_show_what_sessions_run_and_stop_only_a_known_one() {
        let e = env(lead_script(json!({"question": "CHILDMARK find it"}))).await;
        let id = e.create("go").await;
        e.wait_turn_ends(&id, 1).await;
        // The background census may or may not have finished: the view or `null`. `now=true` takes one, which names
        // no session without processes.
        let (s, b) = e.get("/api/census").await;
        assert!(s == 200 && (b.is_null() || b["readable"] == json!(true)), "{b}");
        let (s, b) = e.get("/api/census?now=true").await;
        assert_eq!(s, 200, "{b}");
        assert_eq!((b["readable"].clone(), b["sessions"].clone()), (json!(true), json!({})));
        let (s, b) = e.get("/api/census").await;
        assert_eq!((s, b["readable"].clone()), (200, json!(true)));
        // A known session with nothing running: nothing to kill.
        let (s, b) = e.post(&format!("/api/sessions/{id}/census/kill"), json!({})).await;
        assert_eq!(s, 200, "{b}");
        assert_eq!((b["killed"].clone(), b["left"].clone()), (json!(0), json!([])));
        let (s, b) = e.post("/api/sessions/s-nope/census/kill", json!({})).await;
        assert_eq!(s, 404, "{b}");
        assert_eq!(b["error"], "There is no session s-nope.");
    }

    #[tokio::test]
    async fn the_scope_revoke_route_withdraws_a_granted_host_records_it_and_refuses_bad_input() {
        let e = env(lead_script(json!({"question": "CHILDMARK find it"}))).await;
        let id = e.create("go").await;
        e.wait_turn_ends(&id, 1).await;
        let (_, missions) = e.get("/api/missions").await;
        let mission = missions[0]["id"].as_str().unwrap().to_string();
        let (s, b) =
            e.post(&format!("/api/sessions/{id}/scope"), json!({"hosts": ["a.example.test", "*.b.test"]})).await;
        assert_eq!(s, 202, "{b}");
        e.ledger_state(&mission, "the grant", |l| l["scope_grants"].as_array().is_some_and(|g| !g.is_empty())).await;

        let path = format!("/api/sessions/{id}/scope/revoke");
        let (s, b) = e.post(&path, json!({"hosts": ["A.example.test"], "reason": "wrong target"})).await;
        assert_eq!(
            (s, &b["lead"], &b["revoked"], &b["recorded"]),
            (200, &json!(id), &json!(["a.example.test"]), &json!(["a.example.test"])),
            "{b}"
        );
        let state = e
            .ledger_state(&mission, "the revoke", |l| l["scope_revokes"].as_array().is_some_and(|r| !r.is_empty()))
            .await;
        assert_eq!(state["scope_revokes"][0]["reason"], "wrong target");

        // A host that is no grant by itself (not granted any more, a name under a wildcard) is revoked without a
        // record; a blank or unreadable host and an unknown session are refused; unknown fields and missing fields
        // are bad bodies.
        let (s, b) = e.post(&path, json!({"hosts": ["a.example.test"], "reason": "again"})).await;
        assert_eq!((s, &b["not_granted"], &b["recorded"]), (200, &json!(["a.example.test"]), &json!([])), "{b}");
        let (s, b) = e.post(&path, json!({"hosts": ["x.b.test"]})).await;
        assert_eq!((s, &b["not_granted"]), (200, &json!(["x.b.test"])), "{b}");
        let (s, b) = e.post(&path, json!({"hosts": [" "], "reason": "r"})).await;
        assert_eq!(s, 409, "{b}");
        assert!(b["error"].as_str().unwrap().contains("Name the host"), "{b}");
        let (s, b) = e.post("/api/sessions/s-nope/scope/revoke", json!({"hosts": ["a.test"], "reason": "r"})).await;
        assert_eq!(s, 404, "{b}");
        let (s, _) = e.post(&path, json!({"hosts": ["a.test"], "reason": "r", "extra": 1})).await;
        assert_eq!(s, 400);
        let (s, _) = e.post(&path, json!({"reason": "r"})).await;
        assert_eq!(s, 400);
        // The route the monitor first served is gone: one route revokes.
        let (s, _) = e.post(&format!("/api/missions/{mission}/scope/revoke"), json!({"hosts": ["*.b.test"]})).await;
        assert_eq!(s, 404);
        let (s, b) = e.post(&path, json!({"hosts": ["*.b.test"], "note": "done with it"})).await;
        assert_eq!((s, &b["recorded"]), (200, &json!(["*.b.test"])), "{b}");
    }

    #[tokio::test]
    async fn scope_and_release_routes_answer_for_the_lead_and_refuse_bad_input() {
        let e = env(lead_script(json!({"question": "CHILDMARK find it"}))).await;
        let id = e.create("go").await;
        e.wait_turn_ends(&id, 1).await;
        let (_, detail) = e.get(&format!("/api/sessions/{id}")).await;
        let child = detail["children"][0]["id"].as_str().unwrap().to_string();

        // A child's id reaches its lead, which the receipt names.
        let (s, b) = e
            .post(
                &format!("/api/sessions/{child}/scope"),
                json!({"hosts": ["a.example.test", "*.b.test"], "note": "docs"}),
            )
            .await;
        assert_eq!((s, &b["lead"], &b["hosts"]), (202, &json!(id), &json!(["a.example.test", "*.b.test"])), "{b}");
        assert!(b["ledger"].is_boolean(), "{b}");
        let (s, b) = e.post(&format!("/api/sessions/{id}/scope"), json!({"hosts": ["c.test"]})).await;
        assert_eq!((s, &b["lead"]), (202, &json!(id)), "{b}");

        // Refused: no hosts, a host with a space, an unknown session; unknown fields and a missing list are bad bodies.
        for hosts in [json!([]), json!(["a b"]), json!([" "])] {
            let (s, b) = e.post(&format!("/api/sessions/{id}/scope"), json!({"hosts": hosts})).await;
            assert_eq!(s, 409, "{b}");
            assert!(b["error"].is_string());
        }
        let (s, b) = e.post("/api/sessions/s-nope/scope", json!({"hosts": ["a.test"]})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no session s-nope."));
        let (s, _) = e.post(&format!("/api/sessions/{id}/scope"), json!({"hosts": ["a.test"], "extra": 1})).await;
        assert_eq!(s, 400);
        let (s, _) = e.post(&format!("/api/sessions/{id}/scope"), json!({})).await;
        assert_eq!(s, 400);

        let (s, b) = e.post(&format!("/api/sessions/{child}/release"), json!({"reason": "the target is gone"})).await;
        assert_eq!((s, &b["lead"]), (202, &json!(id)), "{b}");
        let (s, b) = e.post(&format!("/api/sessions/{id}/release"), json!({"reason": "  "})).await;
        assert_eq!(s, 409, "{b}");
        let (s, _) = e.post(&format!("/api/sessions/{id}/release"), json!({})).await;
        assert_eq!(s, 400);
        let (s, _) = e.post(&format!("/api/sessions/{id}/release"), json!({"reason": "x", "extra": 1})).await;
        assert_eq!(s, 400);
        let (s, b) = e.post("/api/sessions/s-nope/release", json!({"reason": "x"})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no session s-nope."));

        // The ledger route still refuses an id that is a path.
        for bad in ["..%2F..%2Fetc", "..%2Fsessions%2Fx"] {
            let (s, b) = e.get(&format!("/api/missions/{bad}/ledger")).await;
            assert_eq!(s, 404, "{bad}: {b}");
        }
    }

    #[tokio::test]
    async fn packs_are_listed_over_the_api() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let (s, v) = e.get("/api/packs").await;
        assert_eq!(s, 200, "{v}");
        let core = &v[0];
        assert_eq!((core["name"].as_str(), core["default_role"].as_str()), (Some("core"), Some("lead")));
        assert_eq!(core["roles"][0]["name"], "lead");
        assert_eq!(core["roles"][0]["starts_agents"], true);
        assert_eq!(core["roles"][0]["top_level"], true);
        assert!(core["intercept"].is_boolean() && core["requires_restricted_network"].is_boolean());
        let (s, _) = json_of(e.http.get(e.url("/api/packs")).send().await.unwrap()).await;
        assert_eq!(s, 401);
    }

    #[tokio::test]
    async fn models_are_listed_reloaded_and_switched_over_the_api() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let (s, v) = e.get("/api/models").await;
        assert_eq!((s, v["default_model"].as_str()), (200, Some("mock")));
        assert_eq!(v["models"].as_array().unwrap().len(), 1);
        let id = e.create("go").await;
        let (s, b) = e.post(&format!("/api/sessions/{id}/model"), json!({"profile": "other"})).await;
        assert_eq!(s, 404, "{b}");
        assert!(b["error"].as_str().unwrap().contains("ferret models reload"), "{b}");
        let (s, _) = e.post(&format!("/api/sessions/{id}/model"), json!({"profile": "mock", "extra": 1})).await;
        assert_eq!(s, 400, "unknown fields are refused");

        // Added to the file and reloaded: usable at once, without a restart.
        let url = e.rt.config().models["mock"].base_url.clone();
        let profile = |name: &str| {
            format!(
                "[models.{name}]\nbase_url = \"{url}\"\nmodel = \"mock\"\ncontext_window = 1000000\nretry_window_s = 1\nretry_max_delay_s = 1\nstall_timeout_s = 30\n"
            )
        };
        let text = format!("default_model = \"mock\"\n\n{}\n{}", profile("mock"), profile("other"));
        std::fs::write(e.rt.paths().config_file(), text).unwrap();
        let (s, r) = e.post("/api/models/reload", json!({})).await;
        assert_eq!((s, &r["added"], &r["changed"]), (200, &json!(["other"]), &json!([])), "{r}");
        let (s, receipt) = e.post(&format!("/api/sessions/{id}/model"), json!({"profile": "other"})).await;
        assert_eq!((s, receipt["model"]["profile"].as_str()), (200, Some("other")), "{receipt}");
        assert_eq!(e.get("/api/models").await.1["models"].as_array().unwrap().len(), 2);

        // The mission's models: one entry per role its lead starts, and a choice per role.
        let (s, m) = e.get(&format!("/api/sessions/{id}/models")).await;
        assert_eq!(
            (s, m["lead"].as_str(), m["lead_model"]["profile"].as_str()),
            (200, Some(id.as_str()), Some("other"))
        );
        assert_eq!(m["roles"][0]["role"], "worker");
        let (s, b) =
            e.post(&format!("/api/sessions/{id}/role-model"), json!({"role": "nope", "profile": "mock"})).await;
        assert_eq!(s, 409, "{b}");
        assert!(b["error"].as_str().unwrap().contains("Its roles: worker, verifier"), "{b}");
        let (s, r) =
            e.post(&format!("/api/sessions/{id}/role-model"), json!({"role": "worker", "profile": "mock"})).await;
        assert_eq!((s, &r["models"]["roles"][0]["chosen"], &r["switched"]), (200, &json!("mock"), &json!([])), "{r}");
        let (s, r) = e.post(&format!("/api/sessions/{id}/role-model"), json!({"role": "worker"})).await;
        assert_eq!(
            (s, &r["models"]["roles"][0]["chosen"]),
            (200, &Value::Null),
            "a choice without a profile clears it"
        );
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn queued_messages_are_listed_edited_removed_sent_now_and_sent_when_the_turn_ends() {
        let script = Script::new(|_, n| if n == 0 { slow_finish("one", 1500) } else { finish("more") });
        let e = env(script).await;
        let id = e.create("first").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let q = format!("/api/sessions/{id}/queued");
        let msg = format!("/api/sessions/{id}/messages");
        let texts = |v: &Value| -> Vec<String> {
            v.as_array().unwrap().iter().map(|m| m["text"].as_str().unwrap().to_string()).collect()
        };
        assert_eq!(e.get(&q).await, (200, json!([])));
        let (s, b) = e.post_text(&msg, "{\"text\": \"x\", \"when\": \"later\"}").await;
        assert_eq!(s, 400, "{b}");
        let (s, a) = e.post(&msg, json!({"text": "a", "when": "after_turn"})).await;
        assert_eq!(s, 202, "{a}");
        let aid = a["queued"]["id"].as_str().unwrap().to_string();
        assert_eq!((a["queued"]["text"].as_str(), a["queued"]["attachments"].clone()), (Some("a"), json!([])));
        assert!(a["queued"]["created_ms"].as_u64().unwrap() > 0);
        let (_, b) = e.post(&msg, json!({"text": "b", "when": "after_turn"})).await;
        let bid = b["queued"]["id"].as_str().unwrap().to_string();
        let (_, c) = e.post(&msg, json!({"text": "c", "when": "after_turn"})).await;
        let cid = c["queued"]["id"].as_str().unwrap().to_string();
        assert_eq!(texts(&e.get(&q).await.1), ["a", "b", "c"]);
        // Edit keeps the place; remove drops one; both then answer 404.
        let r = e.rq(Method::PUT, &format!("{q}/{aid}")).json(&json!({"text": "a2"})).send().await.unwrap();
        let (s, edited) = json_of(r).await;
        assert_eq!((s, edited["id"].as_str(), edited["text"].as_str()), (200, Some(aid.as_str()), Some("a2")));
        let r = e.rq(Method::DELETE, &format!("{q}/{bid}")).send().await.unwrap();
        assert_eq!(json_of(r).await, (200, json!({})));
        let r = e.rq(Method::DELETE, &format!("{q}/{bid}")).send().await.unwrap();
        assert_eq!(json_of(r).await.0, 404);
        let r = e.rq(Method::PUT, &format!("{q}/{bid}")).json(&json!({"text": "z"})).send().await.unwrap();
        assert_eq!(json_of(r).await.0, 404);
        let r = e.rq(Method::PUT, &format!("{q}/{aid}")).json(&json!({"text": "z", "x": 1})).send().await.unwrap();
        assert_eq!(json_of(r).await.0, 400);
        assert_eq!(texts(&e.get(&q).await.1), ["a2", "c"]);
        // Send now: steered into the running lead, off the queue.
        let (s, b) = e.post(&format!("{q}/{cid}/send"), json!({})).await;
        assert_eq!((s, b), (202, json!({})));
        assert_eq!(texts(&e.get(&q).await.1), ["a2"]);
        let (s, _) = e.post(&format!("{q}/{cid}/send"), json!({})).await;
        assert_eq!(s, 404);
        // The rest is sent when the turn ends and starts the next one.
        e.wait_turn_ends(&id, 2).await;
        assert_eq!(e.get(&q).await, (200, json!([])));
        let records = e.records(&id).await;
        let users: Vec<&str> =
            records.iter().filter(|r| r["kind"] == "user_message").filter_map(|r| r["text"].as_str()).collect();
        assert!(users.contains(&"a2") && users.contains(&"c"), "{users:?}");
        // Idle: after_turn is the same as now.
        let (s, b) = e.post(&msg, json!({"text": "idle", "when": "after_turn"})).await;
        assert_eq!((s, b), (202, json!({})));
        e.wait_turn_ends(&id, 3).await;
        // Unknown session: 404.
        assert_eq!(e.get("/api/sessions/s-nope/queued").await.0, 404);
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn operations_round_trip_and_refusals_carry_the_runtimes_sentence() {
        let e = env(Script::new(|_, _| finish("done"))).await;
        let id = e.create("first").await;
        e.wait_turn_ends(&id, 1).await;

        // message: runs another turn
        let (s, b) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "second"})).await;
        assert_eq!((s, b), (202, json!({})));
        e.wait_turn_ends(&id, 2).await;
        let (s, b) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "   "})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (409, "Write a message to send."));

        // stop / resume / reweave
        let (s, b) = e.post(&format!("/api/sessions/{id}/stop"), json!({})).await;
        assert_eq!((s, b), (202, json!({})));
        let (s, b) = e.post(&format!("/api/sessions/{id}/resume"), json!({})).await;
        assert_eq!((s, b), (202, json!({})));
        let (s, b) = e.post(&format!("/api/sessions/{id}/compact"), Value::Null).await;
        assert_eq!((s, b), (202, json!({})));
        e.wait_turn_ends(&id, 3).await;

        // archive: listing, refusal of messages, and back
        let (s, b) = e.post(&format!("/api/sessions/{id}/archive"), json!({"archived": true})).await;
        assert_eq!((s, b), (200, json!({})));
        assert_eq!(e.get("/api/sessions").await.1, json!([]));
        let (s, listed) = e.get("/api/sessions?archived=true").await;
        assert_eq!((s, listed.as_array().unwrap().len()), (200, 1));
        let (s, b) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "x"})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (409, "This session is archived; unarchive it first."));
        let (s, _) = e.post(&format!("/api/sessions/{id}/archive"), json!({"archived": false})).await;
        assert_eq!(s, 200);
        assert_eq!(e.get("/api/sessions").await.1.as_array().unwrap().len(), 1);

        // answer: the finished session left an item
        let (s, inbox) = e.get("/api/inbox").await;
        assert_eq!(s, 200);
        let item = inbox[0]["item"]["item_id"].as_str().unwrap().to_string();
        assert_eq!(inbox[0]["session"], id.as_str());
        let (s, b) = e.post(&format!("/api/inbox/{item}"), json!({"answer": ""})).await;
        assert_eq!((s, b), (202, json!({})));
        // An empty answer to a finished item only dismisses it: no turn starts. The message behind it
        // starts the fourth turn; a turn started by the dismissal would carry the `inbox_answer` trigger.
        let (s, _) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "third"})).await;
        assert_eq!(s, 202);
        e.wait_turn_ends(&id, 4).await;
        assert!(e.rt.inbox().iter().all(|i| i.item.item_id != item));
        let records = e.records(&id).await;
        let starts = records.iter().filter(|r| r["kind"] == "turn_start");
        let triggers: Vec<&Value> = starts.map(|r| &r["trigger"]).collect();
        assert!(triggers.iter().all(|t| **t != "inbox_answer"), "{triggers:?}");
        assert_eq!(triggers.last().copied(), Some(&json!("user")));
        let (s, b) = e.post("/api/inbox/i-nope", json!({"answer": "x"})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no open inbox item i-nope."));
    }

    #[tokio::test]
    async fn a_blocking_item_refuses_an_empty_answer_with_409() {
        let e =
            env(Script::new(
                |_, n| if n == 0 { call("ask_user", json!({"question": "which one?"})) } else { finish("fine") },
            ))
            .await;
        let id = e.create("go").await;
        let end = tokio::time::Instant::now() + WAIT;
        while e.rt.inbox().is_empty() {
            assert!(tokio::time::Instant::now() < end, "no inbox item");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let item = e.get("/api/inbox").await.1[0]["item"]["item_id"].as_str().unwrap().to_string();
        let (s, b) = e.post(&format!("/api/inbox/{item}"), json!({"answer": "  "})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (409, "This item is waiting for an answer; write one."));
        let (s, _) = e.post(&format!("/api/inbox/{item}"), json!({"answer": "the first"})).await;
        assert_eq!(s, 202);
        e.wait_turn_ends(&id, 2).await;
    }

    #[tokio::test]
    async fn unknown_things_are_404_and_bad_requests_are_400() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let missing = "There is no session s-nope.";
        for path in [
            "/api/sessions/s-nope",
            "/api/sessions/s-nope/records",
            "/api/sessions/s-nope/window",
            "/api/sessions/s-nope/net",
            "/api/sessions/s-nope/stream",
        ] {
            let (s, b) = e.get(path).await;
            assert_eq!((s, b["error"].as_str().unwrap()), (404, missing), "{path}");
        }
        for path in ["stop", "resume", "compact", "reweave"] {
            let (s, b) = e.post(&format!("/api/sessions/s-nope/{path}"), json!({})).await;
            assert_eq!((s, b["error"].as_str().unwrap()), (404, missing), "{path}");
        }
        let (s, b) = e.post("/api/sessions/s-nope/messages", json!({"text": "x"})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, missing));
        let (s, b) = e.post("/api/sessions/s-nope/archive", json!({"archived": true})).await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, missing));
        let (s, b) = e.get("/api/blobs/out:0123456789abcdef").await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no stored output out:0123456789abcdef."));
        let (s, b) = e.get("/api/not-a-route").await;
        assert_eq!(s, 404);
        assert!(b["error"].is_string());

        let id = e.create("hi").await;
        let bad = "The request body is not valid: ";
        for body in ["not json", "{\"text\": 5}", "{\"text\": \"x\", \"extra\": 1}", "", "{}"] {
            let (s, b) = e.post_text(&format!("/api/sessions/{id}/messages"), body).await;
            assert_eq!(s, 400, "{body}");
            assert!(b["error"].as_str().unwrap().starts_with(bad), "{b}");
        }
        let (s, b) = e.post_text(&format!("/api/sessions/{id}/archive"), "{\"archived\": \"yes\"}").await;
        assert_eq!(s, 400, "{b}");
        let (s, b) = e.post_text("/api/inbox/i-x", "{\"answers\": \"\"}").await;
        assert_eq!(s, 400, "{b}");
        let (s, b) = e.post("/api/sessions", json!({"workspace": e.ws, "bogus": 1})).await;
        assert_eq!(s, 400, "{b}");
        assert!(b["error"].as_str().unwrap().starts_with(bad));
        for path in [
            "/api/sessions?archived=maybe".to_string(),
            format!("/api/sessions/{id}/records?limit=many"),
            format!("/api/sessions/{id}/records?after=-1"),
            format!("/api/sessions/{id}/stream?after=x"),
            format!("/api/sessions/{id}/net?limit=x"),
            "/api/events?deltas=2".to_string(),
        ] {
            let (s, b) = e.get(&path).await;
            assert_eq!(s, 400, "{path}: {b}");
            assert!(b["error"].is_string());
        }
        // A limit above the maximum is clamped rather than refused.
        let (s, _) = e.get(&format!("/api/sessions/{id}/records?limit=99999")).await;
        assert_eq!(s, 200);
    }

    #[tokio::test]
    async fn gc_route_reports_dry_run_by_default_and_deletes_on_apply() {
        let e = env(Script::new(|_, _| slow_finish("ok", 0))).await;
        let blobs = e.rt.blobs();
        let (orphan, young) = (blobs.put_bytes(b"orphan\n").unwrap(), blobs.put_bytes(b"young\n").unwrap());
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(blobs.root().join(&orphan.id.0[..2]).join(&orphan.id.0))
            .unwrap();
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(7200)).unwrap();
        let fields =
            |r: &Value| [r["applied"].clone(), r["examined"].clone(), r["kept"].clone(), r["collected"].clone()];
        let (s, r) = e.post("/api/gc", json!({})).await;
        assert_eq!((s, fields(&r)), (200, [json!(false), json!(2), json!(1), json!(1)]));
        assert!(blobs.read_all(&orphan.id).is_ok());
        // The old orphan goes; a young blob is never collected.
        let (s, r) = e.post("/api/gc", json!({"apply": true})).await;
        assert_eq!((s, fields(&r)), (200, [json!(true), json!(2), json!(1), json!(1)]));
        assert!(blobs.read_all(&orphan.id).is_err() && blobs.read_all(&young.id).is_ok());
        let (s, r) = e.post_text("/api/gc", "{\"apply\": \"yes\"}").await;
        assert_eq!(s, 400, "{r}");
    }

    // --- streams -------------------------------------------------------------------------------

    #[tokio::test]
    async fn the_stream_replays_the_log_then_delivers_what_is_appended() {
        let e = env(Script::new(|_, n| {
            slow_finish("an answer long enough to arrive in several pieces", if n == 0 { 0 } else { 60 })
        }))
        .await;
        let id = e.create("first").await;
        e.wait_turn_ends(&id, 1).await;
        let log = e.records(&id).await;
        let log_seqs: Vec<u64> = log.iter().map(|r| r["seq"].as_u64().unwrap()).collect();

        let mut stream = e.sse(&format!("/api/sessions/{id}/stream"), &[]).await;
        let (_, first) = stream.next().await.unwrap();
        assert_eq!(first["type"], "status");
        assert_eq!(first["session"], id.as_str());
        assert!(first["status"]["phase"].is_string());

        let mut got = Vec::new();
        for _ in 0..log.len() {
            got.push(stream.next().await.unwrap());
        }
        assert_eq!(record_seqs(&got), log_seqs);
        for (id, ev) in &got {
            assert_eq!(ev["type"], "record");
            assert_eq!(id.as_deref(), Some(ev["record"]["seq"].to_string().as_str()));
            assert_eq!(ev["session"], first["session"]);
        }

        // A message sent now arrives live, after the replay.
        let (s, _) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "second"})).await;
        assert_eq!(s, 202);
        let live = stream.until(is_turn_end).await;
        let live_seqs = record_seqs(&live);
        assert!(live_seqs.len() > 2);
        assert_contiguous_from(&live_seqs, log_seqs.len() as u64);
        for (id, ev) in &live {
            if ev["type"] == "record" {
                assert_eq!(id.as_deref(), Some(ev["record"]["seq"].to_string().as_str()));
            } else {
                assert!(["delta", "status"].contains(&ev["type"].as_str().unwrap()), "{ev}");
                assert!(id.is_none());
            }
        }
        // The whole stream is the log, once.
        let full = e.records(&id.clone()).await;
        let all: Vec<u64> = log_seqs.iter().chain(live_seqs.iter()).copied().collect();
        let full_seqs: Vec<u64> = full.iter().map(|r| r["seq"].as_u64().unwrap()).collect();
        assert_eq!(all, full_seqs[..all.len()]);
    }

    #[tokio::test]
    async fn records_this_build_cannot_read_in_full_are_served_as_stored() {
        use std::io::Write;
        let e = env(Script::new(|_, _| finish("all good"))).await;
        let id = e.create("first").await;
        e.wait_turn_ends(&id, 1).await;
        // Once the session is idle (it writes nothing more until it is given input), add two lines a newer
        // ferret could have written, chained to the last line of the file.
        let end = tokio::time::Instant::now() + WAIT;
        loop {
            let (_, detail) = e.get(&format!("/api/sessions/{id}")).await;
            if detail["status"]["phase"] == "idle" {
                break;
            }
            assert!(tokio::time::Instant::now() < end, "timed out waiting for the session to be idle");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let before = e.records(&id).await;
        let (_, window) = e.get(&format!("/api/sessions/{id}/window")).await;
        let path = e.dir.path().join("home/sessions").join(&id).join("log.jsonl");
        let bytes = std::fs::read(&path).unwrap();
        let tip = bytes[..bytes.len() - 1].rsplit(|b| *b == b'\n').next().unwrap();
        let n = bytes.iter().filter(|b| **b == b'\n').count() as u64;
        assert_eq!(n, before.len() as u64, "the records route serves every line of the file");
        // A kind this build does not know, with spaces and a carriage return between its tokens, and
        // a known kind holding a value this build does not know (an opaque record).
        let unknown = format!(
            "{{\"seq\":{n},\"ts_ms\":7,\"author\":\"harness\",\"prev\":\"{}\",\"kind\":\"from_the_future\", \
             \"x\": [1, 2],\r\"y\":{{\"z\":\"w\"}}}}",
            ferret_core::sha256_hex(tip)
        );
        let opaque = format!(
            "{{\"seq\":{},\"ts_ms\":8,\"author\":\"harness\",\"prev\":\"{}\",\"kind\":\"harness_note\",\
             \"note\":\"from_a_newer_ferret\",\"text\":\"x\"}}",
            n + 1,
            ferret_core::sha256_hex(unknown.as_bytes())
        );
        let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(format!("{unknown}\n{opaque}\n").as_bytes()).unwrap();
        drop(file);
        fn stored(line: &str) -> Value {
            serde_json::from_str(line).unwrap()
        }

        // The page: the records before as they were, then both lines with every field.
        let records = e.records(&id).await;
        assert_eq!(records.len() as u64, n + 2);
        assert_eq!(records[..before.len()], before[..]);
        assert_eq!(records[before.len()], stored(&unknown));
        assert_eq!(records[before.len() + 1], stored(&opaque));
        // Byte for byte, and the `ferret` command reads such a page.
        let path = format!("/api/sessions/{id}/records?after={}", n - 1);
        let body = e.rq(Method::GET, &path).send().await.unwrap().text().await.unwrap();
        assert!(body.contains(&unknown) && body.contains(&opaque), "{body}");
        let page: crate::wire::RecordsPage = serde_json::from_str(&body).unwrap();
        let read: Vec<(u64, &ferret_core::Event)> = page.records.iter().map(|r| (r.seq, &r.event)).collect();
        assert_eq!(read, vec![(n, &ferret_core::Event::Unknown), (n + 1, &ferret_core::Event::Unknown)]);

        // The replay sends the same records.
        let mut stream = e.sse(&format!("/api/sessions/{id}/stream?after={}", n - 1), &[]).await;
        assert_eq!(stream.next().await.unwrap().1["type"], "status");
        for line in [unknown.as_str(), opaque.as_str()] {
            let (event_id, ev) = stream.next().await.unwrap();
            assert_eq!((&ev["type"], &ev["session"]), (&json!("record"), &json!(id)), "{ev}");
            assert_eq!(ev["record"], stored(line));
            assert_eq!(event_id, Some(stored(line)["seq"].to_string()));
        }

        // The weave does not see them.
        let (_, now) = e.get(&format!("/api/sessions/{id}/window")).await;
        for key in ["epoch", "items", "est_tokens"] {
            assert_eq!(now[key], window[key], "{key}");
        }
    }

    #[tokio::test]
    async fn after_and_last_event_id_skip_what_was_seen() {
        let e = env(Script::new(|_, _| finish("done"))).await;
        let id = e.create("first").await;
        e.wait_turn_ends(&id, 1).await;
        let total = e.records(&id).await.len() as u64;
        assert!(total > 6);
        let path = format!("/api/sessions/{id}/stream");

        let mut s = e.sse(&format!("{path}?after=2"), &[]).await;
        assert_eq!(s.next().await.unwrap().1["type"], "status");
        let events = s.until(is_turn_end).await;
        assert_contiguous_from(&record_seqs(&events), 3);

        let mut s = e.sse(&path, &[("Last-Event-ID", "3")]).await;
        assert_eq!(s.next().await.unwrap().1["type"], "status");
        let events = s.until(is_turn_end).await;
        assert_contiguous_from(&record_seqs(&events), 4);

        // The query parameter wins over the header.
        let mut s = e.sse(&format!("{path}?after=4"), &[("Last-Event-ID", "1")]).await;
        s.next().await.unwrap();
        let events = s.until(is_turn_end).await;
        assert_contiguous_from(&record_seqs(&events), 5);

        // Nothing newer than the last record: only live events follow the status.
        let mut s = e.sse(&format!("{path}?after={}", total - 1), &[]).await;
        assert_eq!(s.next().await.unwrap().1["type"], "status");
        let (st, _) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "again"})).await;
        assert_eq!(st, 202);
        let events = s.until(is_turn_end).await;
        assert_contiguous_from(&record_seqs(&events), total);

        // A header that is not a number is ignored.
        let mut s = e.sse(&path, &[("Last-Event-ID", "abc")]).await;
        s.next().await.unwrap();
        assert_eq!(record_seqs(&[s.next().await.unwrap()]), vec![0]);
    }

    #[tokio::test]
    async fn no_record_is_skipped_or_repeated_across_the_replay_and_live_boundary() {
        let e = env(Script::new(|_, n| {
            slow_finish("a reply split into a number of small pieces", if n == 0 { 0 } else { 30 })
        }))
        .await;
        let id = e.create("first").await;
        e.wait_turn_ends(&id, 1).await;

        // Open the stream and send messages at the same moment, and keep sending while the replay
        // and the first live events are in flight.
        let path = format!("/api/sessions/{id}/stream");
        let open = e.sse(&path, &[]);
        let send = async {
            for n in 0..3 {
                let (s, b) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": format!("m{n}")})).await;
                assert!(s == 202 || s == 409, "{b}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let (mut stream, ()) = tokio::join!(open, send);
        let mut turns = 0;
        let mut events = Vec::new();
        let end = tokio::time::Instant::now() + WAIT;
        // Every message that was accepted ends one more turn; wait for the log to say how many.
        loop {
            let (idv, ev) = stream.next().await.unwrap();
            let end_of_turn = is_turn_end(&ev);
            events.push((idv, ev));
            if end_of_turn {
                turns += 1;
                let in_log = e.records(&id).await.iter().filter(|r| r["kind"] == "turn_end").count();
                if turns >= in_log && in_log >= 2 {
                    // Let anything still being written reach the stream, then stop at a turn end.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    if e.records(&id).await.iter().filter(|r| r["kind"] == "turn_end").count() == turns {
                        break;
                    }
                }
            }
            assert!(tokio::time::Instant::now() < end, "the stream did not catch up");
        }
        let seqs = record_seqs(&events);
        assert_contiguous_from(&seqs, 0);
        let log = e.records(&id).await;
        assert_eq!(seqs.len(), log.len());
    }

    #[tokio::test]
    async fn a_lagging_subscriber_is_told_and_the_stream_goes_on() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let id = e.create("hi").await;
        e.wait_turn_ends(&id, 1).await;
        let info = e.rt.session(&SessionId::from(id.as_str())).unwrap();
        let sid = info.meta.id.clone();
        let total = e.records(&id).await.len();

        let (bus_tx, bus_rx) = broadcast::channel(2);
        for n in 0..5 {
            let delta = Delta::Text { text: format!("piece-{n}") };
            bus_tx.send(BusEvent::Delta { session: sid.clone(), req_id: "r".into(), delta }).unwrap();
        }
        // An event of another session and one that is not a record are not delivered. Dropping the
        // sender ends the stream once what was kept has been read.
        drop(bus_tx);
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(pump_session(e.rt.clone(), info, None, bus_rx, tx, CancellationToken::new()));
        let bytes = axum::body::to_bytes(sse_response(rx).into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let events: Vec<Value> = text
            .split("\n\n")
            .filter_map(|b| b.lines().find_map(|l| l.strip_prefix("data:")))
            .map(|d| serde_json::from_str(d.trim()).unwrap())
            .collect();
        let types: Vec<&str> = events.iter().map(|v| v["type"].as_str().unwrap()).collect();
        assert_eq!(types[0], "status");
        let lagged = events.iter().position(|v| v["type"] == "lagged").expect("a lagged event");
        assert_eq!(events[lagged]["missed"], 3);
        assert_eq!(types.iter().filter(|t| **t == "record").count(), total);
        // The two events the bus still held follow.
        let tail: Vec<&Value> = events.iter().skip(lagged + 1).filter(|v| v["type"] == "delta").collect();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0]["delta"]["text"], "piece-3");
        assert_eq!(tail[1]["delta"]["text"], "piece-4");
        assert!(!text.contains("piece-0"));
        // Lagged is not a record: it has no id.
        assert!(text.split("\n\n").filter(|b| b.contains("\"lagged\"")).all(|b| !b.contains("id:")));
    }

    #[tokio::test]
    async fn events_carry_deltas_only_when_asked() {
        let e = env(Script::new(|_, _| finish("an answer with enough text to stream in pieces"))).await;
        let mut plain = e.sse("/api/events", &[]).await;
        let mut with = e.sse("/api/events?deltas=true", &[]).await;
        let id = e.create("hi").await;

        let plain_events = plain.until(is_turn_end).await;
        let with_events = with.until(is_turn_end).await;
        let types = |evs: &[(Option<String>, Value)]| -> Vec<String> {
            evs.iter().map(|(_, v)| v["type"].as_str().unwrap().to_string()).collect()
        };
        let plain_types = types(&plain_events);
        let with_types = types(&with_events);
        assert!(!plain_types.contains(&"delta".to_string()), "{plain_types:?}");
        assert!(with_types.contains(&"delta".to_string()), "{with_types:?}");
        assert!(plain_types.contains(&"session".to_string()));
        assert!(plain_types.contains(&"record".to_string()));
        // Same stream otherwise.
        let without_deltas: Vec<&String> = with_types.iter().filter(|t| *t != "delta").collect();
        assert_eq!(without_deltas, plain_types.iter().collect::<Vec<_>>());
        assert!(plain_events.iter().any(|(_, v)| v["session"] == id.as_str()));
        // No event stream has an `event:` field.
        assert!(!String::from_utf8_lossy(&plain.buf).contains("event:"));
    }

    #[tokio::test]
    async fn stream_headers_are_those_of_an_event_stream() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let id = e.create("hi").await;
        for path in [format!("/api/sessions/{id}/stream"), "/api/events".to_string()] {
            let r = e.rq(Method::GET, &path).send().await.unwrap();
            assert_eq!(r.status(), 200);
            assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"), "{path}");
            assert_eq!(r.headers()["cache-control"], "no-store");
            assert_eq!(r.headers()["x-accel-buffering"], "no");
            assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        }
    }

    #[tokio::test]
    async fn streams_end_when_the_daemon_is_told_to_shut_down() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let mut events = e.sse("/api/events", &[]).await;
        let (s, b) = e.post("/api/shutdown", json!({})).await;
        assert_eq!((s, b), (202, json!({})));
        assert!(e.shutdown.is_cancelled());
        while events.next().await.is_some() {}
    }

    // --- stored outputs ------------------------------------------------------------------------

    #[tokio::test]
    async fn stored_outputs_are_described_downloaded_and_read_by_lines() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let small = e.rt.blobs().put_bytes(b"alpha\nbeta\ngamma\n").unwrap();
        let handle = small.handle();

        let (s, meta) = e.get(&format!("/api/blobs/{handle}")).await;
        assert_eq!(s, 200);
        assert_eq!(meta, json!({"id": small.id.as_str(), "bytes": 17, "lines": 3}));
        let (s, meta_full) = e.get(&format!("/api/blobs/{}", small.id)).await;
        assert_eq!((s, &meta_full), (200, &meta));

        let r = e.rq(Method::GET, &format!("/api/blobs/{handle}/raw")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-type"], "application/octet-stream");
        assert!(r.headers()["content-disposition"].to_str().unwrap().starts_with("attachment"));
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(r.bytes().await.unwrap().as_ref(), b"alpha\nbeta\ngamma\n");

        let (s, all) = e.get(&format!("/api/blobs/{handle}/lines")).await;
        assert_eq!(s, 200);
        assert_eq!(all, json!({"text": "alpha\nbeta\ngamma\n", "first": 1, "last": 3, "total": 3}));
        let (_, part) = e.get(&format!("/api/blobs/{handle}/lines?start=2&end=99")).await;
        assert_eq!(part, json!({"text": "beta\ngamma\n", "first": 2, "last": 3, "total": 3}));
        let (_, zero) = e.get(&format!("/api/blobs/{handle}/lines?start=0&end=1")).await;
        assert_eq!(zero["first"], 1);
        assert_eq!(zero["text"], "alpha\n");
        let (_, beyond) = e.get(&format!("/api/blobs/{handle}/lines?start=10")).await;
        assert_eq!(beyond["text"], "");
        assert_eq!(beyond["total"], 3);
        let (s, b) = e.get(&format!("/api/blobs/{handle}/lines?start=x")).await;
        assert_eq!(s, 400, "{b}");

        let big: String = (1..=6_000).map(|n| format!("line {n}\n")).collect();
        let big = e.rt.blobs().put_bytes(big.as_bytes()).unwrap();
        let (_, first) = e.get(&format!("/api/blobs/{}/lines", big.handle())).await;
        assert_eq!(
            (first["first"].clone(), first["last"].clone(), first["total"].clone()),
            (json!(1), json!(2000), json!(6000))
        );
        let (_, capped) = e.get(&format!("/api/blobs/{}/lines?start=1&end=100000", big.handle())).await;
        assert_eq!(capped["last"], 5000);
        let (_, tail) = e.get(&format!("/api/blobs/{}/lines?start=5500&end=100000", big.handle())).await;
        assert_eq!((tail["first"].clone(), tail["last"].clone()), (json!(5500), json!(6000)));
        assert!(tail["text"].as_str().unwrap().starts_with("line 5500\n"));

        for path in ["zzz/raw", "zzz/lines", "zzz"] {
            let (s, b) = e.get(&format!("/api/blobs/{path}")).await;
            assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no stored output zzz."), "{path}");
        }
    }

    #[tokio::test]
    async fn an_ambiguous_blob_handle_is_a_409_that_lists_the_candidates() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let root = e.rt.blobs().root().join("ab");
        std::fs::create_dir_all(&root).unwrap();
        let (one, two) = (format!("abcdef01{}", "1".repeat(56)), format!("abcdef01{}", "2".repeat(56)));
        std::fs::write(root.join(&one), b"x\n").unwrap();
        std::fs::write(root.join(&two), b"y\n").unwrap();
        for tail in ["", "/raw", "/lines"] {
            let (s, b) = e.get(&format!("/api/blobs/abcdef01{tail}")).await;
            let text = b["error"].as_str().unwrap();
            assert_eq!(s, 409, "{tail}: {text}");
            assert!(text.contains(&one[..16]) && text.contains(&two[..16]), "{text}");
        }
        // A prefix that names none is still a 404.
        let (s, _) = e.get("/api/blobs/abcdef99").await;
        assert_eq!(s, 404);
    }

    #[tokio::test]
    async fn an_ambiguous_long_handle_lists_candidates_that_differ_and_several_means_more_than_listed() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let root = e.rt.blobs().root().join("cd");
        std::fs::create_dir_all(&root).unwrap();
        // Ids that share their first 20 characters: a 16-character shortening would show the same string.
        let id = |n: usize| format!("cd{}{n:02}{}", "7".repeat(18), "0".repeat(42));
        for n in 0..BLOB_CANDIDATES {
            std::fs::write(root.join(id(n)), b"x\n").unwrap();
        }
        let handle = &id(0)[..20];
        let (s, b) = e.get(&format!("/api/blobs/{handle}")).await;
        let text = b["error"].as_str().unwrap();
        assert_eq!(s, 409, "{text}");
        assert!(text.contains(&format!("matches {BLOB_CANDIDATES} stored outputs")), "{text}");
        for n in 0..BLOB_CANDIDATES {
            assert!(text.contains(&id(n)[..22]), "{text}");
        }
        std::fs::write(root.join(id(BLOB_CANDIDATES)), b"x\n").unwrap();
        let (_, b) = e.get(&format!("/api/blobs/{handle}")).await;
        assert!(b["error"].as_str().unwrap().contains("matches several stored outputs"), "{b}");
    }

    #[tokio::test]
    async fn shutdown_cancels_the_token() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        assert!(!e.shutdown.is_cancelled());
        let (s, b) = e.post("/api/shutdown", json!({})).await;
        assert_eq!((s, b), (202, json!({})));
        assert!(e.shutdown.is_cancelled());
    }

    #[tokio::test]
    async fn a_missing_workspace_is_made_only_when_the_request_says_so() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let canon = std::fs::canonicalize(e.dir.path()).unwrap();
        let missing = canon.join("fresh/ws");
        let body = |path: &std::path::Path, create: Option<bool>| {
            let mut b = json!({"workspace": path});
            if let Some(c) = create {
                b["create_workspace"] = json!(c);
            }
            b
        };

        // Missing and no flag (or false): refused with the sentence that says what to do; nothing is made.
        for create in [None, Some(false)] {
            let (s, b) = e.post("/api/sessions", body(&missing, create)).await;
            let text = b["error"].as_str().unwrap();
            assert!(s == 409 && text.contains("does not exist") && text.contains("--create-workspace"), "{s} {b}");
            assert!(!missing.exists());
        }
        // With the flag: made, answered `created: true`, listed as an ordinary session.
        let (s, b) = e.post("/api/sessions", body(&missing, Some(true))).await;
        assert_eq!((s, &b["created"], b["workspace"].as_str()), (201, &json!(true), missing.to_str()), "{b}");
        assert!(missing.is_dir());
        assert!(b["id"].is_string() && b["status"].is_object(), "still a SessionInfo: {b}");
        // The same path again exists: started, `created: false`; an ordinary create says false too.
        let (s, b) = e.post("/api/sessions", body(&missing, Some(true))).await;
        assert_eq!((s, &b["created"]), (201, &json!(false)), "{b}");
        let (s, b) = e.post("/api/sessions", json!({"workspace": e.ws})).await;
        assert_eq!((s, &b["created"]), (201, &json!(false)), "{b}");

        // Refused, with nothing made: inside the ferret home, relative, a file in the way.
        let inside = canon.join("home/newdir");
        let (s, b) = e.post("/api/sessions", body(&inside, Some(true))).await;
        assert!(s == 409 && b["error"].as_str().unwrap().contains("ferret home"), "{s} {b}");
        assert!(!inside.exists());
        let (s, b) = e.post("/api/sessions", body(std::path::Path::new("rel/ws"), Some(true))).await;
        assert!(s == 409 && b["error"].as_str().unwrap().contains("relative path"), "{s} {b}");
        let file = canon.join("afile");
        std::fs::write(&file, "x").unwrap();
        let (s, b) = e.post("/api/sessions", body(&file.join("sub"), Some(true))).await;
        assert!(s == 409 && b["error"].as_str().unwrap().contains("is not a directory"), "{s} {b}");
        let (s, _) = e.post("/api/sessions", json!({"workspace": e.ws, "create_workspace": "yes"})).await;
        assert_eq!(s, 400);
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn fs_dirs_lists_folders_only_and_refuses_the_ferret_home() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let canon = std::fs::canonicalize(e.dir.path()).unwrap();
        let ws = canon.join("ws");
        for d in ["b", "A", ".hid"] {
            std::fs::create_dir_all(ws.join(d)).unwrap();
        }
        std::fs::write(ws.join("file.txt"), "secret name").unwrap();
        std::os::unix::fs::symlink(ws.join("b"), ws.join("lnk")).unwrap();
        std::os::unix::fs::symlink(ws.join("file.txt"), ws.join("filelink")).unwrap();

        let (s, v) = e.get(&format!("/api/fs/dirs?path={}", ws.display())).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(
            (v["path"].as_str(), v["parent"].as_str(), v["more"].as_u64()),
            (ws.to_str(), canon.to_str(), Some(0))
        );
        let names: Vec<_> = v["entries"].as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap()).collect();
        assert_eq!(names, [".hid", "A", "b", "lnk"], "{v}");
        assert_eq!(v["entries"][0], json!({"name": ".hid", "path": ws.join(".hid"), "hidden": true, "link": false}));
        assert_eq!(v["entries"][3]["link"], json!(true));
        assert_eq!(v["entries"][3]["path"], json!(ws.join("b")));
        assert!(!v.to_string().contains("file.txt"), "no file name is returned: {v}");
        assert!(v.get("home").is_some());
        // No path: the home (HOME of this process); relative, missing, a file, the ferret home: refused.
        let (s, v) = e.get("/api/fs/dirs").await;
        assert!(s == 200 || s == 409, "{s} {v}");
        let (s, v) = e.get("/api/fs/dirs?path=rel/x").await;
        assert!(s == 409 && v["error"].as_str().unwrap().contains("not an absolute path"), "{v}");
        let (s, v) = e.get(&format!("/api/fs/dirs?path={}", ws.join("nope").display())).await;
        assert_eq!(s, 404, "{v}");
        let (s, v) = e.get(&format!("/api/fs/dirs?path={}", ws.join("file.txt").display())).await;
        assert!(s == 409 && v["error"].as_str().unwrap().contains("not a folder"), "{v}");
        for p in [canon.join("home"), canon.join("home/sessions")] {
            let (s, v) = e.get(&format!("/api/fs/dirs?path={}", p.display())).await;
            assert!(s == 409 && v["error"].as_str().unwrap().contains("ferret home"), "{p:?} {v}");
        }
        // Listing the folder that holds the home does not show it.
        let (_, v) = e.get(&format!("/api/fs/dirs?path={}", canon.display())).await;
        assert!(!v["entries"].as_array().unwrap().iter().any(|x| x["name"] == "home"), "{v}");
        // The token is needed like for every /api route.
        let r = e.http.get(e.url(&format!("/api/fs/dirs?path={}", ws.display()))).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn workspace_files_are_listed_and_read_inside_the_workspace_only_and_leave_the_record_alone() {
        let e = env(Script::new(|_, _| finish("done"))).await;
        let canon = std::fs::canonicalize(e.dir.path()).unwrap();
        let ws = canon.join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::create_dir_all(ws.join(".ferret")).unwrap();
        std::fs::write(ws.join(".ferret/oracle"), "SECRET").unwrap();
        std::fs::write(ws.join("src/main.rs"), "fn a() {}\nfn b() {}\nfn c() {}\n").unwrap();
        std::fs::write(ws.join("README.md"), "hello").unwrap();
        std::fs::write(ws.join("blob.bin"), [0u8, 1, 2]).unwrap();
        let outside = canon.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("passwd"), "root").unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("out")).unwrap();
        std::os::unix::fs::symlink(outside.join("passwd"), ws.join("pw")).unwrap();
        std::os::unix::fs::symlink(ws.join(".ferret"), ws.join("hl")).unwrap();
        let id = e.create("look").await;
        e.wait_turn_ends(&id, 1).await;
        let before = e.records(&id).await.len();
        let files = |q: &str| format!("/api/sessions/{id}/files{q}");
        let lines = |q: &str| format!("/api/sessions/{id}/files/lines{q}");

        let (s, v) = e.get(&files("")).await;
        assert_eq!(
            (s, v["root"].as_str(), v["path"].as_str(), v["more"].as_u64()),
            (200, ws.to_str(), Some(""), Some(0)),
            "{v}"
        );
        let got: Vec<(&str, &str)> = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["name"].as_str().unwrap(), x["kind"].as_str().unwrap()))
            .collect();
        assert_eq!(
            got,
            [
                (".ferret", "dir"),
                ("src", "dir"),
                ("blob.bin", "file"),
                ("hl", "link"),
                ("out", "link"),
                ("pw", "link"),
                ("README.md", "file")
            ]
        );
        assert_eq!(v["entries"][0]["note"], json!("harness files are not shown"));
        assert_eq!((v["entries"][0]["hidden"].clone(), v["entries"][2]["size"].clone()), (json!(true), json!(3)));
        assert!(v["entries"][6]["mtime_ms"].as_u64().unwrap() > 0);
        let (s, v) = e.get(&files("?path=src")).await;
        assert_eq!(
            (s, v["path"].as_str(), v["entries"][0]["name"].as_str()),
            (200, Some("src"), Some("main.rs")),
            "{v}"
        );

        // Lines: default, a page, past the end, binary.
        let (s, v) = e.get(&lines("?path=src/main.rs")).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(
            (v["text"].as_str(), v["first"].as_u64(), v["last"].as_u64(), v["total"].as_u64()),
            (Some("fn a() {}\nfn b() {}\nfn c() {}\n"), Some(1), Some(3), Some(3))
        );
        assert_eq!(
            (v["total_lines"].as_u64(), v["bytes"].as_u64(), v["binary"].as_bool()),
            (Some(3), Some(30), Some(false))
        );
        assert_eq!(v["path"], json!("src/main.rs"));
        let (_, v) = e.get(&lines("?path=src/main.rs&start=2&count=1")).await;
        assert_eq!(
            (v["text"].as_str(), v["first"].as_u64(), v["last"].as_u64()),
            (Some("fn b() {}\n"), Some(2), Some(2))
        );
        let (_, v) = e.get(&lines("?path=src/main.rs&start=40")).await;
        assert_eq!((v["text"].as_str(), v["total"].as_u64()), (Some(""), Some(3)));
        let (_, v) = e.get(&lines("?path=blob.bin")).await;
        assert_eq!((v["binary"].as_bool(), v["text"].as_str(), v["bytes"].as_u64()), (Some(true), Some(""), Some(3)));

        // Escapes and the harness folder, by name and through links: refused, never listed or read.
        let abs = format!("path={}", outside.display());
        for q in [
            "?path=..",
            "?path=../outside",
            "?path=src/../..",
            &format!("?{abs}"),
            "?path=out",
            "?path=out/passwd",
            "?path=.ferret",
            "?path=hl",
            "?path=.ferret/oracle",
            "?path=hl/oracle",
            "?path=a%00b",
        ] {
            let (s, v) = e.get(&files(q)).await;
            assert_eq!(s, 409, "{q}: {v}");
            assert!(!v.to_string().contains("SECRET") && !v.to_string().contains("root\""), "{q}: {v}");
        }
        for q in [
            "?path=..",
            "?path=../outside/passwd",
            &format!("?{abs}/passwd"),
            "?path=pw",
            "?path=out/passwd",
            "?path=.ferret/oracle",
            "?path=hl/oracle",
            "?path=src",
            "?path=a%00b",
        ] {
            let (s, v) = e.get(&lines(q)).await;
            assert_eq!(s, 409, "{q}: {v}");
            assert!(!v.to_string().contains("SECRET") && !v.to_string().contains("root\n"), "{q}: {v}");
        }
        let (s, v) = e.get(&lines("?path=pw")).await;
        assert!(s == 409 && v["error"].as_str().unwrap().contains("outside the workspace"), "{v}");
        let (s, v) = e.get(&files("?path=nope")).await;
        assert_eq!(s, 404, "{v}");
        let (s, v) = e.get(&lines("?path=nope.txt")).await;
        assert_eq!(s, 404, "{v}");
        let (s, _) = e.get(&lines("")).await;
        assert_eq!(s, 400, "a file route without a path is a bad query");
        let (s, _) = e.get(&lines("?path=README.md&start=x")).await;
        assert_eq!(s, 400);
        let (s, v) = e.get("/api/sessions/s-nope/files").await;
        assert_eq!((s, v["error"].as_str()), (404, Some("There is no session s-nope.")));
        let (s, _) = e.get("/api/sessions/s-nope/files/lines?path=x").await;
        assert_eq!(s, 404);
        let r = e.http.get(e.url(&files(""))).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);

        // Read-only operator reads: the session's log did not change.
        assert_eq!(e.records(&id).await.len(), before);
        e.rt.shutdown().await;
    }
    #[tokio::test]
    async fn a_workspace_that_holds_the_ferret_home_cannot_read_its_token_or_keys_and_one_inside_it_is_refused() {
        let e = env(Script::new(|_, _| finish("done"))).await;
        let canon = std::fs::canonicalize(e.dir.path()).unwrap();
        std::fs::create_dir_all(canon.join("home/keys")).unwrap();
        std::fs::write(canon.join("home/token"), "PERMANENT").unwrap();
        std::fs::write(canon.join("home/keys/x"), "KEY").unwrap();
        std::fs::write(canon.join("note.txt"), "fine").unwrap();
        let (s, b) = e.post("/api/sessions", json!({"workspace": canon})).await;
        assert_eq!(s, 201, "{b}");
        let id = b["id"].as_str().unwrap().to_string();
        let (s, v) = e.get(&format!("/api/sessions/{id}/files/lines?path=note.txt")).await;
        assert_eq!((s, v["text"].as_str()), (200, Some("fine")), "{v}");
        for q in ["home/token", "home/keys/x", "home"] {
            let (s, v) = e.get(&format!("/api/sessions/{id}/files/lines?path={q}")).await;
            assert_eq!(s, 409, "{q}: {v}");
            assert!(
                v["error"].as_str().unwrap().contains("ferret home") && !v.to_string().contains("PERMANENT"),
                "{v}"
            );
        }
        for q in ["home", "home/keys"] {
            let (s, v) = e.get(&format!("/api/sessions/{id}/files?path={q}")).await;
            assert_eq!(s, 409, "{q}: {v}");
        }
        let (s, v) = e.post("/api/sessions", json!({"workspace": canon.join("home")})).await;
        assert!(s == 409 && v["error"].as_str().unwrap().contains("inside the ferret home"), "{s} {v}");
        e.rt.shutdown().await;
    }

    fn pct(s: &str) -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }

    impl Env {
        async fn upload(
            &self,
            workspace: &std::path::Path,
            name: &str,
            body: Vec<u8>,
            ctype: Option<&str>,
        ) -> (u16, Value) {
            let url = format!("/api/uploads?workspace={}&name={}", pct(&workspace.to_string_lossy()), pct(name));
            let mut r = self.rq(Method::POST, &url).body(body);
            if let Some(c) = ctype {
                r = r.header("content-type", c);
            }
            json_of(r.send().await.unwrap()).await
        }
    }

    #[tokio::test]
    async fn uploads_are_stored_named_safely_numbered_and_judged_like_a_new_session() {
        let e = env(Script::new(|_, _| finish("done"))).await;
        let canon = std::fs::canonicalize(e.dir.path()).unwrap();
        let ws = canon.join("ws");
        let (s, v) = e.upload(&ws, "report.csv", b"a,b\n1,2\n".to_vec(), None).await;
        let stored = ws.join(".ferret/uploads/report.csv");
        assert_eq!(
            (s, v["path"].as_str(), v["name"].as_str(), v["bytes"].as_u64(), v["mime"].as_str()),
            (201, stored.to_str(), Some("report.csv"), Some(8), Some("text/csv")),
            "{v}"
        );
        assert_eq!(std::fs::read(&stored).unwrap(), b"a,b\n1,2\n");
        let (s, v) = e.upload(&ws, "report.csv", b"x".to_vec(), Some("application/json")).await;
        assert_eq!(
            (s, v["name"].as_str(), v["mime"].as_str()),
            (201, Some("report-2.csv"), Some("application/json")),
            "{v}"
        );
        let (s, v) = e.upload(&ws, "../../..//.ssh/id\\rsa", b"k".to_vec(), None).await;
        assert_eq!((s, v["name"].as_str()), (201, Some("_.._..__.ssh_id_rsa")), "{v}");
        assert!(ws.join(".ferret/uploads/_.._..__.ssh_id_rsa").is_file());
        let (s, v) = e.upload(&ws, "...", b"k".to_vec(), None).await;
        assert_eq!(s, 400, "{v}");
        let (s, v) = e.get(&format!("/api/uploads?workspace={}", pct(&ws.to_string_lossy()))).await;
        assert_eq!(s, 405, "{v}");
        let r = e.rq(Method::POST, "/api/uploads?name=x").body("x").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 400, "no workspace");
        let r = e
            .rq(Method::POST, &format!("/api/uploads?workspace={}", pct(&ws.to_string_lossy())))
            .body("x")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "no name");
        let r = e.rq(Method::POST, "/api/uploads?workspace=rel&name=x").body("x").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 400, "relative workspace");

        // The cap: exactly the cap is stored, one byte more is 413 and leaves nothing.
        let cap = UPLOAD_MAX_BYTES;
        let (s, v) = e.upload(&ws, "big.bin", vec![7u8; cap + 1], None).await;
        assert_eq!(s, 413, "{v}");
        assert!(v["error"].as_str().unwrap().contains("32 MiB"), "{v}");
        assert!(!ws.join(".ferret/uploads/big.bin").exists());
        let (s, v) = e.upload(&ws, "big.bin", vec![7u8; cap], None).await;
        assert_eq!((s, v["bytes"].as_u64()), (201, Some(cap as u64)), "{v}");

        // Refused workspaces: missing is 404, inside the ferret home 409, a file 409.
        let (s, v) = e.upload(&canon.join("nope"), "x.txt", b"x".to_vec(), None).await;
        assert_eq!(s, 404, "{v}");
        assert!(!canon.join("nope").exists());
        std::fs::create_dir_all(canon.join("home/keys")).unwrap();
        let (s, v) = e.upload(&canon.join("home/keys"), "x.txt", b"x".to_vec(), None).await;
        assert!(s == 409 && v["error"].as_str().unwrap().contains("inside the ferret home"), "{s} {v}");
        assert!(!canon.join("home/keys/.ferret").exists());
        std::fs::write(canon.join("plain.txt"), "p").unwrap();
        let (s, _) = e.upload(&canon.join("plain.txt"), "x.txt", b"x".to_vec(), None).await;
        assert_eq!(s, 409);
        let r = e.http.post(e.url("/api/uploads?workspace=/x&name=y")).body("x").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn an_image_attachment_is_named_in_the_record_and_served_only_when_a_record_names_it() {
        let e = env(Script::new(|_, _| finish("done"))).await;
        let canon = std::fs::canonicalize(e.dir.path()).unwrap();
        let ws = canon.join("ws");
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 2, 8, 6, 0, 0, 0]);
        let (s, up) = e.upload(&ws, "dot.png", png.clone(), Some("image/png")).await;
        assert_eq!(s, 201, "{up}");
        let path = up["path"].as_str().unwrap().to_string();
        let (s, v) = e.post("/api/sessions", json!({"workspace": ws, "message": "look", "attachments": [path]})).await;
        assert_eq!(s, 201, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        e.wait_turn_ends(&id, 1).await;
        let first = e.records(&id).await.into_iter().find(|r| r["kind"] == "user_message").unwrap();
        let image = first["images"][0].clone();
        assert_eq!(
            (image["mime"].as_str(), image["width"].as_u64(), image["height"].as_u64(), image["name"].as_str()),
            (Some("image/png"), Some(3), Some(2), Some("dot.png")),
            "{first}"
        );
        let blob = image["blob"].as_str().unwrap().to_string();

        let r = e.rq(Method::GET, &format!("/api/images/{blob}")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-type"], "image/png");
        assert_eq!(r.headers()["content-disposition"], "inline");
        assert_eq!(r.headers()["cache-control"], "private, max-age=31536000, immutable");
        assert_eq!(r.bytes().await.unwrap().to_vec(), png);

        // A stored blob that no record names (tool output, say), a handle, a short id and junk are all 404.
        let other = e.rt.blobs().put_bytes(b"secret tool output").unwrap().id.as_str().to_string();
        for path in [other.as_str(), &blob[..16], "out:abcdef01", "..%2f..%2fetc", &"0".repeat(64)] {
            let (s, b) = e.get(&format!("/api/images/{path}")).await;
            assert_eq!(s, 404, "{path}: {b}");
        }
    }

    #[tokio::test]
    async fn attachments_ride_a_message_and_a_new_session_and_uploads_are_readable_in_the_files_routes() {
        let e = env(Script::new(|_, _| finish("done"))).await;
        let canon = std::fs::canonicalize(e.dir.path()).unwrap();
        let ws = canon.join("ws");
        let (_, up) = e.upload(&ws, "report.csv", b"a,b\n1,2\n".to_vec(), None).await;
        let path = up["path"].as_str().unwrap().to_string();
        std::fs::write(ws.join("plain.txt"), "p").unwrap();
        let (s, v) = e.post("/api/sessions", json!({"workspace": ws, "attachments": [path]})).await;
        assert_eq!(s, 201, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        e.wait_turn_ends(&id, 1).await;
        let first = e.records(&id).await.into_iter().find(|r| r["kind"] == "user_message").unwrap();
        let text = first["text"].as_str().unwrap().to_string();
        assert!(text.starts_with("Attached files (saved read-only; read them with `read`):\n"), "{text}");
        assert!(text.contains(&format!("- {path} (8 B, text/csv)")), "{text}");

        let (s, _) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "", "attachments": [path]})).await;
        assert_eq!(s, 202);
        e.wait_turn_ends(&id, 2).await;
        let (s, v) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "hi"})).await;
        assert_eq!(s, 202, "{v}");
        let (s, v) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": ""})).await;
        assert_eq!((s, v["error"].as_str()), (409, Some("Write a message to send.")), "{v}");
        let bad = ws.join("plain.txt").to_string_lossy().into_owned();
        let (s, v) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "x", "attachments": [bad]})).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (
                400,
                Some(
                    format!("Attach files with POST /api/uploads first; {bad} is not an upload of this workspace.")
                        .as_str()
                )
            ),
            "{v}"
        );
        let (s, _) = e.post("/api/sessions", json!({"workspace": ws, "attachments": [bad]})).await;
        assert_eq!(s, 400);
        let (s, _) = e.post(&format!("/api/sessions/{id}/messages"), json!({"text": "x", "files": []})).await;
        assert_eq!(s, 400, "unknown fields stay refused");

        // Files routes: the uploads folder, and nothing else under .ferret.
        let files = |q: &str| format!("/api/sessions/{id}/files{q}");
        let (s, v) = e.get(&files("?path=.ferret/uploads")).await;
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["entries"][0]["name"], "report.csv");
        let (s, v) = e.get(&format!("/api/sessions/{id}/files/lines?path=.ferret/uploads/report.csv")).await;
        assert_eq!((s, v["text"].as_str()), (200, Some("a,b\n1,2\n")), "{v}");
        let (s, v) = e.get(&files("?path=.ferret")).await;
        assert_eq!(s, 409, "{v}");
        let (_, root) = e.get(&files("")).await;
        let ferret = root["entries"].as_array().unwrap().iter().find(|x| x["name"] == ".ferret").unwrap().clone();
        assert!(ferret["note"].is_string(), "{ferret}");
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn blob_lines_defaults_end_relative_to_start() {
        let e = env(Script::new(|_, _| finish("x"))).await;
        let text: String = (1..=3_000).map(|n| format!("line {n}\n")).collect();
        let blob = e.rt.blobs().put_bytes(text.as_bytes()).unwrap();
        let (s, body) = e.get(&format!("/api/blobs/{}/lines?start=2500", blob.handle())).await;
        assert_eq!(s, 200);
        assert_eq!((body["first"].clone(), body["last"].clone()), (json!(2500), json!(3000)));
        assert!(body["text"].as_str().unwrap().starts_with("line 2500\n"));
        assert!(body["text"].as_str().unwrap().ends_with("line 3000\n"));
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn pump_session_drops_stale_deltas_of_replayed_requests_and_refreshes_status_on_lag() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let id = e.create("hi").await;
        e.wait_turn_ends(&id, 1).await;
        let info = e.rt.session(&SessionId::from(id.as_str())).unwrap();
        let sid = info.meta.id.clone();
        let records = e.records(&id).await;
        let req_id = records
            .iter()
            .find_map(|r| (r["kind"] == "model_response").then(|| r["req_id"].as_str().map(str::to_string)).flatten())
            .expect("model_response req_id");

        let (bus_tx, bus_rx) = broadcast::channel(4);
        // Overflow so recv() hits Lagged, leaving both a stale completed req_id delta and a live one.
        for _ in 0..5 {
            bus_tx
                .send(BusEvent::Delta {
                    session: sid.clone(),
                    req_id: req_id.clone(),
                    delta: Delta::Text { text: "stale".into() },
                })
                .unwrap();
        }
        bus_tx
            .send(BusEvent::Delta {
                session: sid.clone(),
                req_id: "live-req".into(),
                delta: Delta::Text { text: "fresh".into() },
            })
            .unwrap();
        drop(bus_tx);

        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(pump_session(e.rt.clone(), info, None, bus_rx, tx, CancellationToken::new()));
        let bytes = axum::body::to_bytes(sse_response(rx).into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        let events: Vec<Value> = body
            .split("\n\n")
            .filter_map(|b| b.lines().find_map(|l| l.strip_prefix("data:")))
            .map(|d| serde_json::from_str(d.trim()).unwrap())
            .collect();
        let lagged = events.iter().position(|v| v["type"] == "lagged").expect("lagged event");
        assert_eq!(events.get(lagged + 1).map(|v| &v["type"]), Some(&json!("status")));
        let deltas: Vec<&str> =
            events.iter().filter(|v| v["type"] == "delta").filter_map(|v| v["delta"]["text"].as_str()).collect();
        assert_eq!(deltas, vec!["fresh"]);
        e.rt.shutdown().await;
    }

    /// A `/bin/sh` MCP server: answers by the id it reads, so the script needs no state.
    fn fake_mcp(dir: &std::path::Path) -> String {
        let path = dir.join("fake-mcp.sh");
        std::fs::write(
            &path,
            r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1.0"}}}\n' "$id";;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo","description":"Echo.","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}}\n' "$id";;
    *'"method":"tools/call"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"pong"}]}}\n' "$id";;
  esac
done
"#,
        )
        .unwrap();
        path.display().to_string()
    }

    fn mcp_cfg(script: String) -> impl FnOnce(&mut Config) {
        move |c| {
            let s = ferret_core::config::McpServerCfg {
                command: Some(vec!["/bin/sh".into(), script]),
                ..Default::default()
            };
            c.mcp.servers.insert("fake".into(), s);
        }
    }

    #[tokio::test]
    async fn mcp_routes_without_servers_are_empty_and_refuse_unknown_ones() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let id = e.create("go").await;
        let (s, b) = e.get(&format!("/api/sessions/{id}/mcp")).await;
        assert_eq!((s, b), (200, json!([])));
        let (s, b) = e.get("/api/sessions/s-nope/mcp").await;
        assert_eq!((s, b["error"].as_str().unwrap()), (404, "There is no session s-nope."));
        let (s, b) = e.post("/api/mcp/nope/check", json!({"workspace": e.ws})).await;
        assert_eq!(s, 404, "{b}");
        assert_eq!(b["error"], "There is no MCP server \"nope\" in the configuration.");
        let (s, _) = e.post("/api/mcp/nope/check", json!({})).await;
        assert_eq!(s, 400);
        let (s, _) = e.post("/api/mcp/nope/check", json!({"workspace": "relative"})).await;
        assert_eq!(s, 400);
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn mcp_session_route_lists_the_servers_of_a_session() {
        let tmp = tempfile::tempdir().unwrap();
        let script = fake_mcp(tmp.path());
        let e = env_cfg(Script::new(|_, _| finish("ok")), mcp_cfg(script)).await;
        let id = e.create("go").await;
        let (s, b) = e.get(&format!("/api/sessions/{id}/mcp")).await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b[0]["server"], "fake");
        assert_eq!(b[0]["transport"], "stdio");
        assert_eq!(b[0]["tools"], json!(["mcp__fake__echo"]));
        assert!(b[0]["error"].is_null());
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn mcp_check_route_lists_the_tools_of_a_server() {
        let tmp = tempfile::tempdir().unwrap();
        let script = fake_mcp(tmp.path());
        let e = env_cfg(Script::new(|_, _| finish("ok")), mcp_cfg(script)).await;
        let (s, b) = e.post("/api/mcp/fake/check", json!({"workspace": e.ws})).await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["server_name"], "fake");
        assert_eq!(b["tools"][0]["name"], "echo");
        assert_eq!(b["tools"][0]["read_only_hint"], true);
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn the_creds_routes_answer_with_the_right_statuses_and_never_a_value() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let secret = "s3cr3t-session-value-9f2";
        let (st, b) = e.get("/api/targets/nope/creds").await;
        assert_eq!(st, 404, "{b}");
        let (st, b) = e.post("/api/targets", json!({"name": "acme", "scope": ["*.acme.test"]})).await;
        assert_eq!(st, 201, "{b}");
        let item = json!({"kind": "cookie", "name": "session", "value": secret, "host": "www.acme.test"});
        let (st, b) = e.post("/api/targets/acme/creds", json!({"set": {"profile": "default", "items": [item]}})).await;
        assert_eq!(st, 200, "{b}");
        assert!(!b.to_string().contains(secret));
        let out = json!({"kind": "cookie", "name": "x", "value": secret, "host": "evil.test"});
        let (st, b) = e.post("/api/targets/acme/creds", json!({"set": {"items": [out]}})).await;
        assert_eq!(st, 409, "{b}");
        let (st, _) = e.post("/api/targets/acme/creds", json!({})).await;
        assert_eq!(st, 400);
        let (st, _) = e.post("/api/targets/acme/creds", json!({"stop": "x", "record": {}})).await;
        assert_eq!(st, 400);
        let (st, b) = e.post("/api/targets/acme/creds", json!({"stop": "nope"})).await;
        assert_eq!(st, 404, "{b}");
        for path in ["/api/targets/acme/creds", "/api/targets/acme/creds/default"] {
            let (st, b) = e.get(path).await;
            assert_eq!(st, 200, "{b}");
            assert!(!b.to_string().contains(secret), "{b}");
        }
        let (st, _) = e.get("/api/targets/acme/creds/missing").await;
        assert_eq!(st, 404);
        let (st, _) = e.get("/api/targets/acme/creds/record/nope?after=0").await;
        assert_eq!(st, 404);
        let r = e.rq(Method::DELETE, "/api/targets/acme/creds/default").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 204);
        let r = e.rq(Method::DELETE, "/api/targets/acme/creds/default").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 404);
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn auth_rate_limiter_returns_429_with_retry_after_on_repeated_bad_bearer_and_login_codes() {
        let e = env(Script::new(|_, _| finish("ok"))).await;

        // 1. Repeated bad bearer attempts trigger 429 + Retry-After after AUTH_FAIL_LIMIT failures.
        for i in 0..auth::AUTH_FAIL_LIMIT {
            let r = e.http.get(e.url("/api/status")).bearer_auth("bad-token").send().await.unwrap();
            assert_eq!(r.status().as_u16(), 401, "attempt {i}");
        }
        let r = e.http.get(e.url("/api/status")).bearer_auth("bad-token").send().await.unwrap();
        assert_eq!(r.status().as_u16(), 429);
        let retry_after: u64 = r
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .expect("Retry-After header on 429");
        assert!((1..=60).contains(&retry_after), "unexpected Retry-After: {retry_after}");
        let (_, body) = json_of(r).await;
        assert!(body["error"].as_str().unwrap().contains("Too many failed"), "{body}");

        // Bad `/?token=` also returns 429 + Retry-After + CSP while bearer lockout is active.
        let r_idx = e.http.get(e.url("/?token=wrong")).send().await.unwrap();
        assert_eq!(r_idx.status().as_u16(), 429);
        assert!(r_idx.headers().get(header::RETRY_AFTER).is_some());
        assert_eq!(r_idx.headers()["content-security-policy"], ui::CSP);

        // Legitimate valid-token traffic MUST NOT be interfered with during bad-token lockout!
        let (s, _) = e.get("/api/status").await;
        assert_eq!(s, 200);
        let r_valid_idx = e.http.get(e.url(&format!("/?token={}", e.token))).send().await.unwrap();
        assert_eq!(r_valid_idx.status().as_u16(), 303);

        // 2. Repeated bad login-code attempts on POST /api/web-sessions trigger 429 + Retry-After.
        for i in 0..auth::AUTH_FAIL_LIMIT {
            let r = e
                .http
                .post(e.url("/api/web-sessions"))
                .json(&json!({ "code": format!("bad-code-{i}") }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 401, "login attempt {i}");
        }
        let valid_code = e.logins.mint_code();
        let r_locked =
            e.http.post(e.url("/api/web-sessions")).json(&json!({ "code": valid_code })).send().await.unwrap();
        assert_eq!(r_locked.status().as_u16(), 429);
        let retry_login: u64 = r_locked
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .expect("Retry-After header on login 429");
        assert!((1..=60).contains(&retry_login), "unexpected Retry-After: {retry_login}");

        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn har_and_sarif_routes_sanitize_by_default_and_honor_sanitize_false() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let id = e.create("go").await;
        let (_, detail) = e.get(&format!("/api/sessions/{id}")).await;
        let mission = detail["mission"].as_str().unwrap().to_string();

        let har_payload = json!({
            "log": {
                "version": "1.2",
                "entries": [{
                    "startedDateTime": "2026-11-27T14:00:00Z",
                    "time": 12.0,
                    "request": {
                        "method": "GET",
                        "url": "https://app.example.test/api/v1?api_key=raw-query-secret-999",
                        "httpVersion": "HTTP/1.1",
                        "headers": [
                            { "name": "Authorization", "value": "Bearer supersecret-har-token-1234" },
                            { "name": "Cookie", "value": "session=rawcookie9876" }
                        ]
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "httpVersion": "HTTP/1.1",
                        "headers": [],
                        "content": { "text": "ok" }
                    }
                }]
            }
        });
        let (s, imp) = e.post(&format!("/api/missions/{mission}/har"), har_payload).await;
        assert_eq!(s, 200, "{imp}");

        // Default HAR export redacts secrets.
        let (s, sanitized) = e.get(&format!("/api/missions/{mission}/har")).await;
        assert_eq!(s, 200, "{sanitized}");
        let san_text = sanitized.to_string();
        assert!(!san_text.contains("supersecret-har-token-1234"), "Authorization leaked: {san_text}");
        assert!(!san_text.contains("rawcookie9876"), "Cookie leaked: {san_text}");
        assert!(!san_text.contains("raw-query-secret-999"), "api_key leaked: {san_text}");
        assert_eq!(sanitized["log"]["_sanitized"], json!(true));

        // Explicit `?sanitize=false` opts out of redaction.
        let (s, raw_har) = e.get(&format!("/api/missions/{mission}/har?sanitize=false")).await;
        assert_eq!(s, 200, "{raw_har}");
        let raw_text = raw_har.to_string();
        assert!(raw_text.contains("supersecret-har-token-1234"), "expected raw Authorization: {raw_text}");
        assert!(raw_text.contains("rawcookie9876"), "expected raw Cookie: {raw_text}");

        // Invalid boolean query value returns 400.
        let (s, _) = e.get(&format!("/api/missions/{mission}/har?sanitize=maybe")).await;
        assert_eq!(s, 400);

        // SARIF accepts default (sanitized) and explicit sanitize=true/false; rejects invalid bool.
        let (s, sarif_def) = e.get(&format!("/api/missions/{mission}/sarif")).await;
        assert_eq!(s, 200, "{sarif_def}");
        assert_eq!(sarif_def["version"], "2.1.0");
        let (s, sarif_raw) = e.get(&format!("/api/missions/{mission}/sarif?sanitize=false")).await;
        assert_eq!(s, 200, "{sarif_raw}");
        assert_eq!(sarif_raw["version"], "2.1.0");
        let (s, _) = e.get(&format!("/api/missions/{mission}/sarif?sanitize=nope")).await;
        assert_eq!(s, 400);

        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn scope_revoke_and_panic_routes_enforce_auth_csrf_and_status_codes() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let id = e.create("go").await;

        let (s, _) = e
            .post(&format!("/api/sessions/{id}/scope"), json!({"hosts": ["api.example.test", "cdn.example.test"]}))
            .await;
        assert_eq!(s, 202);

        // Auth + Origin CSRF guards on both revoke and panic endpoints.
        for (method, path, body) in [
            (Method::POST, format!("/api/sessions/{id}/scope/revoke"), json!({"hosts": ["api.example.test"]})),
            (Method::POST, "/api/panic".to_string(), json!({"reason": "drill"})),
        ] {
            let r_unauth = e.http.request(method.clone(), e.url(&path)).json(&body).send().await.unwrap();
            assert_eq!(r_unauth.status().as_u16(), 401, "{method} {path}");
            let r_csrf =
                e.rq(method.clone(), &path).header("Origin", "http://evil.example").json(&body).send().await.unwrap();
            assert_eq!(r_csrf.status().as_u16(), 403, "{method} {path}");
        }

        // POST /api/sessions/{id}/scope/revoke returns 200 ScopeRevokeReceipt.
        let (s, b) = e
            .post(
                &format!("/api/sessions/{id}/scope/revoke"),
                json!({"hosts": ["api.example.test"], "note": "finished"}),
            )
            .await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["revoked"], json!(["api.example.test"]));
        assert!(b["connections_cut"].is_u64());

        // One route revokes: `DELETE /api/sessions/{id}/scope` is not a second one; the host is revoked by the route.
        let r_del = e
            .rq(Method::DELETE, &format!("/api/sessions/{id}/scope"))
            .json(&json!({"hosts": ["cdn.example.test"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_del.status().as_u16(), 405);
        let (s, b) = e.post(&format!("/api/sessions/{id}/scope/revoke"), json!({"hosts": ["cdn.example.test"]})).await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["revoked"], json!(["cdn.example.test"]));

        // Error mapping: unknown session -> 404, empty/bad hosts -> 409, unknown field -> 400.
        let (s, _) = e.post("/api/sessions/s-nope/scope/revoke", json!({"hosts": ["a.test"]})).await;
        assert_eq!(s, 404);
        let (s, _) = e.post(&format!("/api/sessions/{id}/scope/revoke"), json!({"hosts": []})).await;
        assert_eq!(s, 409);
        let (s, _) =
            e.post(&format!("/api/sessions/{id}/scope/revoke"), json!({"hosts": ["a.test"], "extra": true})).await;
        assert_eq!(s, 400);

        // POST /api/panic accepts empty body, JSON {}, or {"reason": "..."}, and rejects unknown fields.
        let (s, _) = e.post("/api/panic", json!({"unknown": 1})).await;
        assert_eq!(s, 400);
        let r_empty = e.rq(Method::POST, "/api/panic").send().await.unwrap();
        let (s, b_empty) = json_of(r_empty).await;
        assert_eq!(s, 200, "{b_empty}");
        assert!(b_empty["connections_cut"].is_u64());
        assert!(b_empty["sessions_stopped"].is_array());
        assert!(b_empty["boxes_torn_down"].is_u64());
        assert!(b_empty["rewrites_disabled"].is_u64());

        let (s, b_reason) = e.post("/api/panic", json!({"reason": "operator drill"})).await;
        assert_eq!(s, 200, "{b_reason}");
        assert!(b_reason["connections_cut"].is_u64());

        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn target_import_scope_route_enforces_auth_limits_and_merges_scope() {
        let e = env(Script::new(|_, _| finish("ok"))).await;

        // 1. Unknown target -> 404.
        let (st, b) = e.post("/api/targets/missing/import-scope", json!({"payload": "api.acme.test"})).await;
        assert_eq!(st, 404, "{b}");

        // 2. Create target.
        let (st, b) = e.post("/api/targets", json!({"name": "acme", "scope": ["app.acme.test"]})).await;
        assert_eq!(st, 201, "{b}");

        // 3. Auth & CSRF gates apply to POST /api/targets/{name}/import-scope.
        let r_unauth = e
            .http
            .post(e.url("/api/targets/acme/import-scope"))
            .json(&json!({"payload": "api.acme.test"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status().as_u16(), 401);
        let r_csrf = e
            .rq(Method::POST, "/api/targets/acme/import-scope")
            .header(header::ORIGIN, "http://evil.example")
            .json(&json!({"payload": "api.acme.test"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_csrf.status().as_u16(), 403);

        // 4. Unknown field -> 400 (deny_unknown_fields).
        let (st, _) =
            e.post("/api/targets/acme/import-scope", json!({"payload": "api.acme.test", "extra": true})).await;
        assert_eq!(st, 400);

        // 5. Empty payload or unsupported format -> 400.
        let (st, _) = e.post("/api/targets/acme/import-scope", json!({"payload": "   "})).await;
        assert_eq!(st, 400);
        let (st, _) =
            e.post("/api/targets/acme/import-scope", json!({"format": "bogus", "payload": "api.acme.test"})).await;
        assert_eq!(st, 400);

        // 6. Valid HackerOne JSON with omitted format (defaults to "auto") -> 200 OK.
        let h1 = serde_json::json!({
            "structured_scopes": [
                { "asset_type": "URL", "asset_identifier": "https://api.acme.test/v1", "eligible_for_submission": true },
                { "asset_type": "WILDCARD", "asset_identifier": "*.cdn.acme.test", "eligible_for_submission": true },
                { "asset_type": "URL", "asset_identifier": "https://status.acme.test", "eligible_for_submission": false }
            ]
        })
        .to_string();
        let (st, b) = e.post("/api/targets/acme/import-scope", json!({"payload": h1})).await;
        assert_eq!(st, 200, "{b}");
        assert_eq!(b["target"], "acme");
        assert_eq!(b["format"], "hackerone");
        assert_eq!(b["added_scope"], 2);
        assert_eq!(b["added_exclude"], 1);
        assert_eq!(b["total_scope"], 3);
        assert_eq!(b["total_exclude"], 1);

        // 7. Re-importing the same scope is idempotent (+0/+0).
        let (st, b2) = e.post("/api/targets/acme/import-scope", json!({"format": "hackerone", "payload": h1})).await;
        assert_eq!(st, 200, "{b2}");
        assert_eq!(b2["added_scope"], 0);
        assert_eq!(b2["added_exclude"], 0);
        assert_eq!(b2["total_scope"], 3);
        assert_eq!(b2["total_exclude"], 1);

        // 8. Body over 4 MiB -> 413 Payload Too Large.
        let oversized = format!(r#"{{"payload":"{}"}}"#, "a".repeat(SCOPE_IMPORT_MAX_BYTES + 64));
        let r_big = e
            .rq(Method::POST, "/api/targets/acme/import-scope")
            .header(header::CONTENT_TYPE, "application/json")
            .body(oversized)
            .send()
            .await
            .unwrap();
        assert_eq!(r_big.status().as_u16(), 413);

        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn create_session_passes_through_multi_principal_creds_profiles_without_leaking_secrets() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let (st, b) = e.post("/api/targets", json!({"name": "acme", "scope": ["*.acme.test"]})).await;
        assert_eq!(st, 201, "{b}");
        let secret_a = "tok-user-a-9f8e7d";
        let secret_b = "tok-user-b-6c5b4a";
        let (st, b) = e
            .post(
                "/api/targets/acme/creds",
                json!({"set": {"profile": "user_a", "items": [{"kind": "header", "name": "Authorization", "value": format!("Bearer {secret_a}"), "host": "api.acme.test"}]}}),
            )
            .await;
        assert_eq!(st, 200, "{b}");
        let (st, b) = e
            .post(
                "/api/targets/acme/creds",
                json!({"set": {"profile": "user_b", "items": [{"kind": "header", "name": "Authorization", "value": format!("Bearer {secret_b}"), "host": "api.acme.test"}]}}),
            )
            .await;
        assert_eq!(st, 200, "{b}");

        let (st, created) = e
            .post(
                "/api/sessions",
                json!({
                    "workspace": e.ws,
                    "role": "chat",
                    "target": "acme",
                    "creds": "user_a",
                    "creds_profiles": ["user_a", "user_b"]
                }),
            )
            .await;
        assert_eq!(st, 201, "{created}");
        let raw = created.to_string();
        assert!(!raw.contains(secret_a) && !raw.contains(secret_b), "secrets must never appear in SessionInfo");
        assert_eq!(created["creds"]["profile"], "user_a");
        let profiles: Vec<&str> = created["creds_profiles"]
            .as_array()
            .expect("creds_profiles array")
            .iter()
            .filter_map(|v| v["profile"].as_str())
            .collect();
        assert_eq!(profiles, vec!["user_a", "user_b"]);

        let sid = created["id"].as_str().unwrap();
        let (st, detail) = e.get(&format!("/api/sessions/{sid}")).await;
        assert_eq!(st, 200, "{detail}");
        assert_eq!(detail["creds"]["profile"], "user_a");
        assert_eq!(detail["creds_profiles"].as_array().map(Vec::len), Some(2));
        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn session_files_raw_downloads_complete_file_and_advisory_and_packs_routes_work() {
        let e = env(Script::new(|_, _| finish("ok"))).await;
        let full: String = (1..=2_500).map(|i| format!("row-{i:04}\n")).collect();
        std::fs::write(e.ws.join("report.log"), full.as_bytes()).unwrap();

        let (st, created) = e.post("/api/sessions", json!({"workspace": e.ws, "role": "lead"})).await;
        assert_eq!(st, 201, "{created}");
        let sid = created["id"].as_str().unwrap();
        let mid = created["mission"].as_str().unwrap();

        // Full-file download (>2,000 lines) with octet-stream + attachment + nosniff.
        let resp = e.rq(Method::GET, &format!("/api/sessions/{sid}/files/raw?path=report.log")).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert_eq!(resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).and_then(|v| v.to_str().ok()), Some("nosniff"));
        let disp = resp.headers().get(header::CONTENT_DISPOSITION).and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(disp.contains("attachment") && disp.contains("report.log"), "{disp}");
        let downloaded = resp.bytes().await.unwrap();
        assert_eq!(downloaded.as_ref(), full.as_bytes());

        // Missing query or traversal refused cleanly.
        let (st_bad, _) = e.get(&format!("/api/sessions/{sid}/files/raw")).await;
        assert_eq!(st_bad, 400);
        let (st_trav, _) = e.get(&format!("/api/sessions/{sid}/files/raw?path=../outside")).await;
        assert_eq!(st_trav, 409);

        // Enriched GET /api/packs exposes tools and may_spawn for role preview.
        let (st_packs, packs_json) = e.get("/api/packs").await;
        assert_eq!(st_packs, 200, "{packs_json}");
        let core_lead = packs_json
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "core")
            .and_then(|p| p["roles"].as_array())
            .and_then(|rs| rs.iter().find(|r| r["name"] == "lead"))
            .expect("core lead role");
        assert!(core_lead["tools"].as_array().is_some_and(|t| !t.is_empty()), "{core_lead}");
        assert!(core_lead["may_spawn"].as_array().is_some_and(|m| !m.is_empty()), "{core_lead}");

        // GET /api/missions/{id}/advisory.md exports Markdown attachment (and 404 on unknown finding).
        let adv_resp = e.rq(Method::GET, &format!("/api/missions/{mid}/advisory.md")).send().await.unwrap();
        assert_eq!(adv_resp.status().as_u16(), 200);
        assert_eq!(
            adv_resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("text/markdown; charset=utf-8")
        );
        let adv_text = adv_resp.text().await.unwrap();
        assert!(adv_text.contains(mid), "{adv_text}");

        let missing_fn =
            e.rq(Method::GET, &format!("/api/missions/{mid}/advisory.md?finding=fn-nope")).send().await.unwrap();
        assert_eq!(missing_fn.status().as_u16(), 404);

        // Cross-crate GraphView surfaces findings, dispositions, dead_ends, passive, and resolves.
        let (st_t, _) = e.post("/api/targets", json!({"name": "acme", "scope": ["api.acme.test"]})).await;
        assert_eq!(st_t, 201);
        let store = ferret_core::target::TargetStore::new(e.rt.paths().targets_dir());
        store
            .append(
                "acme",
                vec![
                    ferret_core::target::GraphLine::Resolves {
                        host: "api.acme.test".into(),
                        ip: "93.184.216.34".into(),
                        mission: mid.into(),
                        at_ms: 100,
                        prev: String::new(),
                    },
                    ferret_core::target::GraphLine::SecurityFinding {
                        id: "fn-1".into(),
                        mission: mid.into(),
                        title: "IDOR on /v2/users".into(),
                        vuln_class: "cwe_639".into(),
                        surface: "https://api.acme.test/v2/users".into(),
                        param_or_sink: "id".into(),
                        severity: "high".into(),
                        confidence: "high".into(),
                        at_ms: 200,
                        prev: String::new(),
                    },
                    ferret_core::target::GraphLine::Disposition {
                        mission: mid.into(),
                        surface: "https://api.acme.test/v2/login".into(),
                        risk_area: "sqli".into(),
                        disposition: "ruled_out".into(),
                        note: "bound params".into(),
                        at_ms: 300,
                        control_sha256: None,
                        control_location: None,
                        prev: String::new(),
                    },
                ],
            )
            .unwrap();
        let (st_g, graph) = e.get("/api/targets/acme/graph").await;
        assert_eq!(st_g, 200, "{graph}");
        assert_eq!(graph["findings"].as_array().map(Vec::len), Some(1));
        assert_eq!(graph["dispositions"].as_array().map(Vec::len), Some(1));
        assert_eq!(graph["resolves"].as_array().map(Vec::len), Some(1));
        assert!(
            graph["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["locator"] == "api.acme.test" && n["status"] == "finding"),
            "{graph}"
        );

        // DeskNotifierGuard increments and decrements cleanly on drop.
        let guard = e.rt.register_desk_notifier();
        drop(guard);

        e.rt.shutdown().await;
    }

    #[tokio::test]
    async fn message_endpoint_accepts_optional_request_id_idempotently_and_rejects_unknown_fields() {
        let e = env(Script::sequence(vec![Reply::text("ok").into()])).await;
        let (_, body) = e.post("/api/sessions", json!({ "workspace": e.ws, "role": "chat" })).await;
        let id = body["id"].as_str().unwrap().to_string();

        // Unknown field is rejected with 400 (`deny_unknown_fields`).
        let (st_bad, _) =
            e.post(&format!("/api/sessions/{id}/messages"), json!({ "text": "hi", "unexpected": 1 })).await;
        assert_eq!(st_bad, 400);

        // Retrying with the same `request_id` returns 202 both times and records the message once.
        let (st1, _) = e
            .post(&format!("/api/sessions/{id}/messages"), json!({ "text": "hello once", "request_id": "req-api-1" }))
            .await;
        assert_eq!(st1, 202);
        let (st2, _) = e
            .post(&format!("/api/sessions/{id}/messages"), json!({ "text": "hello once", "request_id": "req-api-1" }))
            .await;
        assert_eq!(st2, 202);

        let mut completed = false;
        for _ in 0..200 {
            if e.rt
                .records(&SessionId::from(id.as_str()), None, 100)
                .is_ok_and(|rs| rs.iter().any(|r| matches!(r.event, LogEvent::TurnEnd { .. })))
            {
                completed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(completed, "turn did not complete");
        let (st3, _) = e
            .post(&format!("/api/sessions/{id}/messages"), json!({ "text": "hello once", "request_id": "req-api-1" }))
            .await;
        assert_eq!(st3, 202);

        let user_msgs: Vec<_> =
            e.rt.records(&SessionId::from(id.as_str()), None, 100)
                .unwrap()
                .into_iter()
                .filter(|r| matches!(r.event, LogEvent::UserMessage { .. }))
                .collect();
        assert_eq!(user_msgs.len(), 1);
        e.rt.shutdown().await;
    }
}
