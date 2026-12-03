//! JSON bodies of the API that are not runtime types. Field names are the wire format.
//!
//! Everything else on the wire is the serde form of a type from `ferret_agent::runtime`
//! (`SessionInfo`, `NewSession`, `InboxEntry`, `WindowView`, `LedgerView`, `MissionInfo`, `NetEntry`,
//! `ModelHealth`, `RuleReceipt`, `ScopeReceipt`, `BusEvent`) or `ferret_core` (`Record`, `BlobRef`).

use ferret_agent::runtime::{ModelHealth, SessionInfo};
use ferret_core::event::{Record, Seq};
use ferret_core::log::record_from_value;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

/// `GET /api/status`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatusView {
    pub version: String,
    pub pid: u32,
    pub started_ms: u64,
    /// Address the API listens on, `127.0.0.1:7878`.
    pub bind: String,
    pub proxy_port: u16,
    /// The ferret home directory.
    pub home: String,
    /// The command sandbox mode: `seatbelt`, `bubblewrap` or `none` (unconfined).
    #[serde(default)]
    pub sandbox: String,
    /// The egress network mode for tools: `deny_all`, `allowlist` or `open`.
    #[serde(default)]
    pub network: String,
    /// Space on the volume that holds the ferret home; `null` when it cannot be read.
    #[serde(default)]
    pub disk: Option<DiskSpace>,
    pub models: Vec<ModelHealth>,
    pub sessions_total: usize,
    /// Sessions a task is driving.
    pub sessions_active: usize,
    /// Sessions in the middle of a turn.
    pub sessions_running: usize,
    pub inbox_open: usize,
    /// Whether sandboxed commands can reach the network outside the egress proxy, from the sandbox self-probe (E2);
    /// `null` from a daemon that predates it.
    #[serde(default)]
    pub egress: Option<ferret_agent::egress::EgressView>,
    /// What the monitor says in a word, from `GET /api/monitor`'s `MonitorStatus`; `null` when `[monitor] enabled =
    /// false` or from a daemon that predates it.
    #[serde(default)]
    pub monitor: Option<MonitorBrief>,
    /// Live default model profile name (when configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    /// Live health of the optional two-way Signal bridge (`None` when `[signal]` is disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<SignalStatusView>,
}

/// Live health snapshot of the optional two-way Signal bridge (`StatusView.signal`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalStatusView {
    pub enabled: bool,
    pub connected: bool,
    pub account: String,
    pub recipient: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_send_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub dropped_events: u64,
    #[serde(default)]
    pub pending_sends: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub muted_until_ms: Option<u64>,
    #[serde(default)]
    pub guests_enabled: bool,
    #[serde(default)]
    pub guests_approved: usize,
    #[serde(default)]
    pub guests_pending: usize,
}

/// Thread-safe live health state shared between the Signal bridge and `GET /api/status`.
#[derive(Debug)]
pub struct SignalHealth {
    inner: std::sync::RwLock<SignalStatusView>,
}

impl SignalHealth {
    /// Initialize from `[signal]` configuration.
    pub fn from_config(cfg: &ferret_core::config::SignalCfg) -> Self {
        Self {
            inner: std::sync::RwLock::new(SignalStatusView {
                enabled: cfg.enabled,
                connected: false,
                account: cfg.account.trim().to_string(),
                recipient: cfg.recipient.trim().to_string(),
                last_event_ms: None,
                last_send_ms: None,
                last_error: None,
                dropped_events: 0,
                pending_sends: 0,
                muted_until_ms: None,
                guests_enabled: cfg.guests.enabled,
                guests_approved: 0,
                guests_pending: 0,
            }),
        }
    }

    /// Initialize a disabled health tracker (for tests or configs without Signal).
    pub fn disabled() -> Self {
        Self { inner: std::sync::RwLock::new(SignalStatusView::default()) }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, SignalStatusView> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, SignalStatusView> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Full snapshot of the current Signal bridge health.
    pub fn snapshot(&self) -> SignalStatusView {
        self.read().clone()
    }

    /// Snapshot when Signal is enabled; `None` when disabled.
    pub fn snapshot_if_enabled(&self) -> Option<SignalStatusView> {
        let view = self.read();
        view.enabled.then(|| view.clone())
    }

    /// Apply an atomic update to the underlying [`SignalStatusView`].
    pub fn update(&self, f: impl FnOnce(&mut SignalStatusView)) {
        f(&mut self.write());
    }

    pub fn set_connected(&self, connected: bool) {
        let mut w = self.write();
        w.connected = connected;
        if connected {
            w.last_error = None;
        }
    }

    pub fn record_event(&self, now_ms: u64) {
        self.write().last_event_ms = Some(now_ms);
    }

    pub fn record_send_ok(&self, now_ms: u64) {
        let mut w = self.write();
        w.last_send_ms = Some(now_ms);
        w.last_error = None;
    }

    pub fn record_error(&self, err: impl Into<String>) {
        self.write().last_error = Some(err.into());
    }

    pub fn clear_error(&self) {
        self.write().last_error = None;
    }

    pub fn add_dropped_events(&self, n: u64) {
        let mut w = self.write();
        w.dropped_events = w.dropped_events.saturating_add(n);
    }

    pub fn set_pending_sends(&self, n: usize) {
        self.write().pending_sends = n;
    }

    pub fn set_muted_until(&self, until_ms: Option<u64>) {
        self.write().muted_until_ms = until_ms;
    }

    pub fn set_guest_counts(&self, approved: usize, pending: usize) {
        let mut w = self.write();
        w.guests_approved = approved;
        w.guests_pending = pending;
    }
}

/// The monitor in one line of `ferret status`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MonitorBrief {
    /// `shadow`, `degraded` or `down`.
    pub state: String,
    pub open_flags: u64,
    pub egress_unbounded: bool,
}

/// Free space below which `ferret status` warns that sessions will soon fail to write: 5 GiB, or 5 percent of the
/// volume. The runtime raises its low-disk notification at the same point.
pub use ferret_agent::runtime::{LOW_DISK_BYTES, LOW_DISK_PERCENT};

/// Space on a volume, in bytes: what the daemon's user can still write (`free_bytes`), and the volume's size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSpace {
    pub free_bytes: u64,
    pub total_bytes: u64,
}

impl DiskSpace {
    /// Less than `LOW_DISK_BYTES`, or less than `LOW_DISK_PERCENT` of the volume, is free (the runtime's rule).
    pub fn is_low(&self) -> bool {
        ferret_agent::runtime::disk_is_low(self.free_bytes, self.total_bytes)
    }
}

/// `POST /api/sessions` answers `201` with this: the session, as `GET /api/sessions` lists it, and whether the
/// request made the workspace folder (`create_workspace`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CreatedSession {
    #[serde(flatten)]
    pub info: SessionInfo,
    #[serde(default)]
    pub created: bool,
}

/// `GET /api/fs/dirs`: the folders inside one folder of the daemon's machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirsView {
    /// The folder, absolute, symlinks resolved.
    pub path: String,
    /// Its parent; `null` for `/`.
    pub parent: Option<String>,
    /// The daemon user's home directory; `null` when it is not known.
    pub home: Option<String>,
    /// Folders only, sorted case-insensitively, at most [`FS_MAX_ENTRIES`].
    pub entries: Vec<DirEntryView>,
    /// Folders that were left out because of the cap.
    #[serde(default)]
    pub more: u64,
    /// Read-only git working-tree cleanliness when `path` lies inside a git worktree (`None` otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitDirStatus>,
}

/// Lightweight read-only git status of a folder (`DirsView.git`); never lists file names or contents.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDirStatus {
    /// True when `git status --porcelain=v1` reports at least one modified, staged, or untracked path.
    pub dirty: bool,
    /// Count of changed/untracked entries reported by `git status --porcelain=v1`.
    #[serde(default)]
    pub changed: u64,
    /// Current branch name when on a branch (`None` when detached or unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// Enriched `GET /api/packs` role view: [`ferret_agent::runtime::RoleView`] plus tool and child-role capabilities.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRoleDetailView {
    #[serde(flatten)]
    pub role: ferret_agent::runtime::RoleView,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub may_spawn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// Enriched `GET /api/packs` pack view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackDetailView {
    pub name: String,
    pub description: String,
    pub default_role: String,
    pub intercept: bool,
    pub requires_restricted_network: bool,
    pub roles: Vec<PackRoleDetailView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntryView {
    pub name: String,
    /// Absolute; for a symlink to a folder, the folder it resolves to.
    pub path: String,
    /// The name starts with a dot.
    pub hidden: bool,
    /// A symlink to a folder.
    #[serde(default)]
    pub link: bool,
}

/// Entries one listing returns at most (`GET /api/fs/dirs`, `GET /api/sessions/{id}/files`).
pub const FS_MAX_ENTRIES: usize = 2_000;

/// `GET /api/sessions/{id}/files`: one folder of the session's workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesView {
    /// The canonical workspace.
    pub root: String,
    /// The folder, relative to the root, `/`-separated; empty for the root.
    pub path: String,
    /// Folders first, then the rest; each group sorted case-insensitively; at most [`FS_MAX_ENTRIES`].
    pub entries: Vec<FileEntryView>,
    /// Entries that were left out because of the cap.
    #[serde(default)]
    pub more: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntryView {
    pub name: String,
    /// `dir`, `file`, `link` (a symlink, never followed by the listing) or `other` (socket, FIFO, device).
    pub kind: String,
    /// Bytes (of the link itself for a `link`); 0 when it could not be read.
    pub size: u64,
    /// Modification time, milliseconds since the epoch; 0 when it could not be read.
    pub mtime_ms: u64,
    /// The name starts with a dot.
    pub hidden: bool,
    /// Present when the entry is shown but cannot be opened (`.ferret`: harness files are not shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Present when the entry could not be examined: why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `GET /api/sessions/{id}/files/lines`: lines of one file of the session's workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLinesView {
    /// As asked, normalised: relative to the workspace, `/`-separated.
    pub path: String,
    /// As [`LinesView`]: the lines `first..=last` (1-based), each with its newline.
    pub text: String,
    pub first: u64,
    pub last: u64,
    /// Lines in the whole file; also sent as `total_lines`.
    pub total: u64,
    pub total_lines: u64,
    pub bytes: u64,
    pub mtime_ms: u64,
    /// The file holds a NUL byte in its first 8 KiB: no lines are sent.
    pub binary: bool,
}

/// `GET /api/sessions/{id}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionDetail {
    #[serde(flatten)]
    pub info: SessionInfo,
    /// The agents this session started, oldest first.
    pub children: Vec<SessionInfo>,
    /// Sequence number of the last readable record in the session's log (`None` when empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<Seq>,
}

/// `GET /api/sessions/{id}/records`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecordsPage {
    /// A record served as stored because the daemon could not read it in full (written by a newer ferret)
    /// is read as the log reader reads it: `Event::Unknown` when its header is sound.
    #[serde(deserialize_with = "records_as_stored")]
    pub records: Vec<Record>,
    /// Pass as `after` to get the next page; `null` when this page reached the end of the log.
    pub next_after: Option<Seq>,
    /// With `before`: pass it as `before` to get the page before this one; `null` at the start of the log.
    #[serde(default)]
    pub prev_before: Option<Seq>,
}

fn records_as_stored<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Record>, D::Error> {
    Vec::<serde_json::Value>::deserialize(deserializer)?
        .iter()
        .map(|value| record_from_value(value).ok_or_else(|| D::Error::custom("an entry of `records` is not a record")))
        .collect()
}

/// `GET /api/blobs/{id}/lines`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinesView {
    pub text: String,
    /// 1-based, inclusive.
    pub first: u64,
    pub last: u64,
    pub total: u64,
}

/// Body of `POST /api/sessions/{id}/messages`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageBody {
    /// May be empty when `attachments` is not.
    pub text: String,
    /// Uploads of the session's workspace (`POST /api/uploads`), absolute paths; `docs/UPLOADS.md`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<String>,
    /// `now` (the default): the lead takes it at its next step, or starts a turn when idle. `after_turn`:
    /// held until the lead's turn ends, then sent as the start of the next one (the same as `now` while the
    /// lead is idle). Any other value is a `400`.
    #[serde(default, skip_serializing_if = "MessageWhen::is_now")]
    pub when: MessageWhen,
}

/// When a message is sent (`MessageBody.when`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageWhen {
    #[default]
    Now,
    AfterTurn,
}

impl MessageWhen {
    fn is_now(&self) -> bool {
        *self == MessageWhen::Now
    }
}

/// Body of `PUT /api/sessions/{id}/queued/{qid}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedEditBody {
    pub text: String,
}

/// Answer of `POST /api/sessions/{id}/messages` (`202`) when the message was queued: `{"queued": {id, text,
/// attachments, created_ms}}`. A message sent at once is answered `{}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedReceipt {
    pub queued: ferret_agent::session::QueuedMessage,
}

/// Answer of `POST /api/uploads` (`201`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadView {
    /// Absolute path of the stored file, `<workspace>/.ferret/uploads/<name>`.
    pub path: String,
    /// The stored name (sanitised, and numbered when the name was taken).
    pub name: String,
    pub bytes: u64,
    pub mime: String,
}

/// Body of `POST /api/sessions/{id}/rules`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleBody {
    pub text: String,
}

/// Body of `POST /api/sessions/{id}/approvals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalBody {
    pub text: String,
    /// What the approval covers. Left out or blank, a mission that keeps a ledger records a stock
    /// scope in its place (the answer's `stock`).
    #[serde(default)]
    pub scope: String,
}

/// Body of `POST /api/sessions/{id}/rules/{rule_id}/withdraw`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawBody {
    /// Why the rule is withdrawn. Left out or blank, the runtime records a stock reason in its place.
    #[serde(default)]
    pub reason: String,
}

/// Body of `POST /api/sessions/{id}/scope`: hosts the operator lets the mission's tools reach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeBody {
    /// One host per entry, as the egress rules write them (`api.example.com`, `*.example.com`).
    pub hosts: Vec<String>,
    /// Why, for the ledger. Left out, nothing is recorded with the grant.
    #[serde(default)]
    pub note: Option<String>,
}

/// The answer to `POST /api/sessions/{id}/scope`.
pub use ferret_agent::runtime::ScopeReceipt;
/// Body of `POST /api/sessions/{id}/scope/revoke`: the operator revokes hosts from the mission of the session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeRevokeBody {
    /// One host per entry: a grant as it was granted (compared ignoring case), or any host, `*.suffix`, address or
    /// CIDR block, optionally with `:port`. Required (an empty list is refused by the runtime).
    pub hosts: Vec<String>,
    /// Why; kept in the ledger and shown to the lead. Left out, the ledger records `no reason given`. `note` is the
    /// same field.
    #[serde(default, alias = "note")]
    pub reason: Option<String>,
}

/// The answers to `POST /api/sessions/{id}/scope/revoke`, `POST /api/panic` and
/// `POST /api/targets/{name}/import-scope`.
pub use ferret_agent::{PanicReport, ScopeImportResult, ScopeRevokeReceipt};

fn default_auto() -> String {
    "auto".to_string()
}

/// Body of `POST /api/targets/{name}/import-scope`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeImportBody {
    #[serde(default = "default_auto")]
    pub format: String,
    pub payload: String,
}

/// Body of `POST /api/panic`. Optional; an empty body or `{}` stops everything without a reason.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanicBody {
    #[serde(default)]
    pub reason: Option<String>,
}

/// What `GET /api/sessions/{id}/mcp` answers per server, and what the check route and `ferret mcp list`
/// show (the types live with the runtime's MCP wiring).
pub use ferret_agent::mcp::{McpCheckTool, McpCheckView, McpConfigured, McpServerView};

/// Body of `POST /api/mcp/{server}/check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCheckBody {
    /// The absolute path of an existing workspace folder: the check runs the server the way a session
    /// there would.
    pub workspace: String,
}

/// Body of `POST /api/sessions/{id}/release`: the operator closes the mission without the goal established.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBody {
    /// Why the result is accepted short of the goal. Required.
    pub reason: String,
}

/// Body of `POST /api/inbox/{item_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerBody {
    pub answer: String,
}

/// Body of `POST /api/sessions/{id}/archive`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveBody {
    pub archived: bool,
}

/// Body of `POST /api/sessions/{id}/rename`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameBody {
    pub title: String,
}

/// Body of `POST /api/sessions/{id}/model`: the model profile to switch the session to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelBody {
    pub profile: String,
}

/// Body of `POST /api/sessions/{id}/role-model`: choose (or clear, `profile` null) the model the
/// mission starts its agents of `role` on; `role` `*` covers every role the lead starts. `now` also moves
/// the mission's running agents of that role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleModelBody {
    pub role: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub now: bool,
}

/// Answer of `GET /api/models`: the live model profiles, as `ferret models reload` last read them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelsView {
    /// The profile a session uses when none is named (empty: none set).
    pub default_model: String,
    pub models: Vec<ModelHealth>,
}

/// Body of `POST /api/gc`. An empty object is a dry run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcBody {
    #[serde(default)]
    pub apply: bool,
}

/// Body of every response whose status is not 2xx.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// A sentence for the operator.
    pub error: String,
}

/// `daemon.json` in the ferret home: which process is serving it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonFile {
    pub pid: u32,
    pub bind: String,
    pub started_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_health_tracks_guest_telemetry_and_deserializes_legacy_views() {
        let cfg = ferret_core::config::SignalCfg {
            enabled: true,
            account: "+15550100".into(),
            recipient: "+15550199".into(),
            guests: ferret_core::config::SignalGuestsCfg {
                enabled: true,
                ..ferret_core::config::SignalGuestsCfg::default()
            },
            ..ferret_core::config::SignalCfg::default()
        };

        let health = SignalHealth::from_config(&cfg);
        let snap = health.snapshot();
        assert!(snap.enabled);
        assert!(snap.guests_enabled);
        assert_eq!((snap.guests_approved, snap.guests_pending), (0, 0));

        health.set_guest_counts(4, 2);
        let updated = health.snapshot();
        assert_eq!((updated.guests_approved, updated.guests_pending), (4, 2));

        // Older daemon JSON without guest fields deserializes cleanly via #[serde(default)].
        let legacy = r#"{"enabled":true,"connected":true,"account":"+15550100","recipient":"+15550199"}"#;
        let parsed: SignalStatusView = serde_json::from_str(legacy).unwrap();
        assert!(!parsed.guests_enabled);
        assert_eq!((parsed.guests_approved, parsed.guests_pending), (0, 0));
    }

    #[test]
    fn scope_import_body_defaults_format_to_auto_and_denies_unknown_fields() {
        let b: ScopeImportBody = serde_json::from_str(r#"{"payload":"a.test"}"#).unwrap();
        assert_eq!(b.format, "auto");
        assert_eq!(b.payload, "a.test");

        let explicit: ScopeImportBody = serde_json::from_str(r#"{"format":"hackerone","payload":"{}"}"#).unwrap();
        assert_eq!(explicit.format, "hackerone");

        assert!(serde_json::from_str::<ScopeImportBody>(r#"{"payload":"a.test","extra":1}"#).is_err());
    }
}
