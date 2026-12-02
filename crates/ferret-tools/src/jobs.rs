//! Background jobs: commands that outlive the tool call that started them.
//!
//! CONTRACT.
//!
//! A job is a [`crate::proc::Running`] command with an id (`j1`, `j2`, … per table). The table owns
//! it from `register` on. A watcher task per job waits for it to end; when it does, the watcher
//! normalises and stores the job's complete output (`view::store_text`), marks the job ended, and
//! sends [`JobEvent::Settled`] — exactly once per job, whether it ended by itself or was killed.
//! `register` sends [`JobEvent::Registered`] first. The runtime turns these events into log records
//! and a wake-up for the session; this module only reports. Running jobs are not ledger obligations:
//! `finish` is refused while work is still running.
//!
//! - `allocate()`: the next id and its output/status file paths, `<dir>/<id>.out` and `<dir>/<id>.status`
//!   (creates `dir`). Ids are never reused within a table; `resume_from(n)` makes the next id `j{n+1}`
//!   (used after a restart).
//! - `wait(id, timeout, cancel)`: returns when the job has ended, the timeout elapsed, or `cancel`
//!   fired. The view contains the output written since the previous `wait`/`peek` of this job
//!   (`new_output`, raw bytes; the read position advances), the byte offset it starts at, and the
//!   state. Unknown id → a sentence listing the known job ids (or saying there are none).
//! - `peek(id)`: like `wait` with no waiting.
//! - A job is running until its whole process group is empty, not only until its leader has exited;
//!   its exit status is the leader's. `kill`, `kill_all` and `Drop` act on the group whether or not the
//!   leader is still there. From the moment the leader exits, `leader_status(id)` gives its status;
//!   when the rest of the group is then stopped (by `kill`, or for the output limit) the job settles
//!   as `Ended` with that status and `detail` says that what it left running was stopped.
//! - `kill(id, grace)`: `Running::terminate_within` (the grace period ends early when the output
//!   passes `max_output_bytes`); the job settles as `Killed` when its leader was still running.
//!   Killing an ended job is not an error: the view simply shows its state.
//! - `kill_all(grace)`: every running job, concurrently; returns when all have settled.
//!   `kill_all_because(grace, why)` does the same, and a job it stops settles with `why` as its `detail`
//!   (in place of `stopped` in the detail of a job whose command had already exited).
//! - `list()`: all jobs, in id order.
//! - A job whose output passes `max_output_bytes` is killed (SIGKILL, no grace) by its watcher and
//!   settles as `Killed` with `detail` saying the output limit was reached. Output is never read back
//!   beyond its first `max_output_bytes`; `detail` says when the rest was discarded.
//! - A job that settles as `Ended(TrackingFailed)` (its group could not be confirmed stopped, or no longer is
//!   the recorded one) keeps its pid record and owner marker, so that the clearing below can still find and
//!   stop it at the next start; every other job removes them.
//! - When `max_memory_bytes` is set on the table (`JobTable::with_max_memory_bytes` /
//!   `JobTable::set_max_memory_bytes`, or `FERRET_MAX_MEMORY_BYTES`), a job whose process-group
//!   resident footprint exceeds `max_memory_bytes` is terminated (`terminate_within`) by its watcher
//!   and settles as `Killed` with `detail` `killed: memory limit ({measured} MiB exceeded {limit} MiB
//!   — harness guard, not target OOM evidence)`.
//! - `JobTable::new` clears what a crashed daemon left in `dir` (`clear_leftovers`, which can also be
//!   called for a directory without building a table): for every `jN.pid` record it kills the recorded
//!   process group if that group is confirmed to be the recorded one (`proc::kill_recorded_group`), then
//!   reads the status file and removes the pid record. A command whose group was already gone and whose
//!   status file holds an exit code ended by itself while no daemon watched it: its output and status
//!   files are kept until the session has taken them (`ended_while_down`, then `discard`). The output
//!   and status files of every other command are removed. `leftovers()` says what was found: the id,
//!   whether the group was killed, or was alive but could not be confirmed and was therefore left
//!   running, the exit code the status file holds, and the output file; each is logged. Records
//!   written by this very process (a table of it that is still winding down) are left alone, and no id
//!   that has files in `dir` is handed out again.
//! - `ended_while_down(id)`: for a job of an earlier daemon that has no pid record left (the sweep
//!   removed it, or its watcher did before the daemon went down) and whose status file holds an exit
//!   code, that code and its output stored as a settled job's is (at most `max_output_bytes`; `detail`
//!   says when the rest was discarded or storing failed). `discard(id)` removes such a job's output
//!   and status files once the session has recorded its end. Both leave alone the files of a job this
//!   table runs and of a command that still has a pid record.
//!
//! Additions beyond the contract (this file only): `register_from` (a job whose first bytes the model
//! was already shown), `output_blob`, `elapsed_ms`, `leader_status` and `detail` (what the job tools
//! report). A table that is dropped kills every job still running.
//!
//! ## Watched output
//! `register_watched` takes a [`Watch`]: a regular expression (`Watch::new`: Rust `regex` syntax, at
//! most `WATCH_PATTERN_MAX_CHARS` characters, not blank; a refusal is a sentence), the least time
//! between two reports, and how many reports there may be. While the job runs its watcher looks at
//! the output written since the last look every `SCAN_EVERY`, from the byte the job was registered
//! from, whole lines only, as `view::store_text` would normalise them (escape sequences removed,
//! overwritten lines collapsed), so a pattern is matched against the text the model reads. Output
//! that normalises as binary matches nothing, and nothing past `max_output_bytes` is looked at.
//! - A line that matches is reported `MATCH_SETTLE` after it was seen (what follows it at once is
//!   then there too), and no sooner than the watch's gap after the previous report; lines matching
//!   in between are part of the same report.
//! - A report is [`JobEvent::Matched`]: the *part* of the output it is about, stored
//!   (`view::store_text`; `None` only when storing failed) — from up to `MATCH_CONTEXT_LINES` lines
//!   before the first unreported matching line (looked for in the `MATCH_CONTEXT_BYTES` before it,
//!   never reaching into an earlier part) to the last whole line written, at most
//!   `MATCH_PART_MAX_BYTES` — the byte offset it starts at, the first `MATCH_LINES_MAX` matching
//!   lines of it with their line numbers in the stored part, how many lines of it match in all,
//!   and whether this was the watch's last report. Parts are disjoint and in order; the next look
//!   starts where the part ended.
//! - When the job ends by itself, what is left is looked at once more (an unfinished last line
//!   included) and a match is reported at once, before `Settled`, with `running: false`. A job that
//!   is killed gets no such report. After its last report a watch looks at nothing more.
//! - `watching(id)` is the pattern of a running job's watch that can still report.
//!
//! Tests required (real processes, sandbox mode `none`, tempfile): a job that finishes sends
//! Registered then Settled with its stored output and exit status; `wait` returns early on end and on
//! timeout; successive waits return disjoint, contiguous output; `kill`; `kill_all` with several
//! jobs, and the detail `kill_all_because` gives; output-limit kill; unknown id; `list`; `resume_from`;
//! no event is sent twice; a previous daemon's job that ended by itself is reported with its exit
//! code, keeps its files until `discard`, and `ended_while_down` stores its output; a watched job
//! reports a matching line while it runs, with the stored part, the line's number in it and the
//! lines before it; reports keep the gap and their parts are disjoint; the last report says so and
//! nothing follows it; a match in the last output of a job that ends is reported before `Settled`,
//! and not for a job that is killed; `Watch::new` refusals.

use crate::proc::{self, Ended, RecordedGroup, Running, WaitEnd};
use ferret_core::admit::normalize;
use ferret_core::{BlobRef, BlobStore, CallId};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

/// How often the new output of a watched job is looked at.
const SCAN_EVERY: Duration = Duration::from_millis(500);
/// A matching line is reported this long after it was seen, so that what the command wrote right
/// after it is in the stored part too.
const MATCH_SETTLE: Duration = Duration::from_millis(750);
/// Most bytes of output read in one look.
const SCAN_CHUNK: u64 = 4 * 1024 * 1024;
/// Most chunks read in one look.
const SCAN_CHUNKS: u32 = 4;
/// Most bytes of output stored with one report.
pub const MATCH_PART_MAX_BYTES: u64 = 1024 * 1024;
/// Lines kept before the first matching line of a report, and how far back they are looked for.
pub const MATCH_CONTEXT_LINES: usize = 10;
const MATCH_CONTEXT_BYTES: u64 = 16 * 1024;
/// Most matching lines one report carries; the others are counted.
pub const MATCH_LINES_MAX: usize = 10;
/// Longest pattern a watch takes.
pub const WATCH_PATTERN_MAX_CHARS: usize = 300;
/// Largest compiled program of a watch's pattern, in bytes.
const WATCH_PROGRAM_MAX_BYTES: usize = 1 << 20;

/// What the output of a background job is watched for.
#[derive(Clone, Debug)]
pub struct Watch {
    pattern: Regex,
    /// The least time between two reports.
    gap: Duration,
    /// The watch ends with this report.
    max_reports: u32,
}

impl Watch {
    /// A watch for lines matching `pattern`, reporting at most once per `gap` and at most `max_reports`
    /// times (at least once). The error is a sentence for the model.
    pub fn new(pattern: &str, gap: Duration, max_reports: u32) -> Result<Watch, String> {
        if pattern.trim().is_empty() {
            return Err("`wake_on` is empty, which would match every line. Give a regular expression for the lines you want to be told of, or leave `wake_on` out.".to_string());
        }
        let chars = pattern.chars().count();
        if chars > WATCH_PATTERN_MAX_CHARS {
            return Err(format!(
                "`wake_on` is {chars} characters long; the most is {WATCH_PATTERN_MAX_CHARS}. Give a shorter regular expression: one that matches the few words that mark the line."
            ));
        }
        match regex::RegexBuilder::new(pattern).size_limit(WATCH_PROGRAM_MAX_BYTES).build() {
            Ok(pattern) => Ok(Watch { pattern, gap, max_reports: max_reports.max(1) }),
            Err(e) => Err(format!(
                "`wake_on` is not a regular expression that can be used ({}). It is matched against each line of the output in Rust regex syntax, which has no look-around and no backreferences; write `(?i)` first to ignore case. Correct it, or leave `wake_on` out.",
                e.to_string().replace('\n', " ")
            )),
        }
    }

    /// The pattern as it was given.
    pub fn pattern(&self) -> &str {
        self.pattern.as_str()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobState {
    Running,
    Ended(Ended),
    Killed,
}

impl JobState {
    /// `running`, `exit 0`, `killed`, ….
    pub fn outcome(&self) -> String {
        match self {
            JobState::Running => "running".to_string(),
            JobState::Ended(e) => e.outcome(),
            JobState::Killed => "killed".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobInfo {
    pub id: String,
    pub call_id: CallId,
    pub command: String,
    pub pid: u32,
    pub started_ms: u64,
    pub out_path: PathBuf,
    pub exit_path: PathBuf,
    pub state: JobState,
    pub output_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobView {
    pub info: JobInfo,
    /// Output written since this job was last looked at.
    pub new_output: Vec<u8>,
    /// Byte offset of `new_output` in the job's whole output.
    pub from: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobEvent {
    Registered(JobInfo),
    Settled {
        info: JobInfo,
        /// The complete output, stored. `None` only when storing failed.
        output: Option<BlobRef>,
        /// Why it ended, when that needs saying (output limit, storage failure).
        detail: String,
    },
    /// Lines of a watched job's output matched its pattern.
    Matched(JobMatch),
}

/// One report of a watch: the part of the job's output it is about, and the lines of it that matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobMatch {
    pub info: JobInfo,
    /// The pattern as the call gave it.
    pub pattern: String,
    /// The part, stored as every view reads it. `None` only when storing failed.
    pub output: Option<BlobRef>,
    /// Byte offset of the part in the job's whole output.
    pub from: u64,
    /// The first matching lines of the part: 1-based line number in the stored part, and the line.
    pub lines: Vec<(u64, String)>,
    /// Lines of the part that match, in all.
    pub matches: u64,
    /// The watch ends with this report.
    pub last: bool,
    /// False for the report made when the job had ended by itself.
    pub running: bool,
}

/// How long `kill` waits, beyond the grace period, for the watcher to report the job settled.
const KILL_REPORT_SLACK: Duration = Duration::from_secs(15);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)).unwrap_or(0)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn id_number(id: &str) -> Option<u64> {
    id.strip_prefix('j').and_then(|n| n.parse().ok())
}

fn id_order(id: &str) -> (u64, String) {
    (id_number(id).unwrap_or(u64::MAX), id.to_string())
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// The bytes of `path` from offset `from` up to offset `max` (or the end, when that comes first).
fn read_from(path: &Path, from: u64, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let end = f.metadata()?.len().min(max);
    if from >= end {
        return Ok(Vec::new());
    }
    f.seek(SeekFrom::Start(from))?;
    let mut buf = Vec::new();
    f.take(end.saturating_sub(from)).read_to_end(&mut buf)?;
    Ok(buf)
}

struct St {
    info: JobInfo,
    read_pos: u64,
    ended_ms: Option<u64>,
    blob: Option<BlobRef>,
    /// The leader's status, from the moment it has exited while its group lives on.
    leader: Option<Ended>,
    /// The `detail` of the settled event, when there was something to say.
    detail: Option<String>,
    /// The pattern of this job's watch, while it can still report.
    watching: Option<String>,
}

/// One job, shared by the table and its watcher.
struct Shared {
    st: Mutex<St>,
    /// Becomes true, once, after the job has settled and its event has been sent.
    ended: tokio::sync::watch::Sender<bool>,
    /// Cancelled to ask the watcher to stop the job.
    stop: CancellationToken,
    grace: Mutex<Duration>,
    /// Why a stop asked for it, for the `detail` of its `Settled` event (`kill_all_because`); empty otherwise.
    why: Mutex<String>,
    /// Output is read back only up to this many bytes.
    limit: u64,
}

/// A command record found in a jobs directory by [`clear_leftovers`]: the command of a daemon that is
/// no longer there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leftover {
    pub id: String,
    /// The recorded leader pid (0 when the record was unreadable).
    pub pid: u32,
    /// Whether its process group was alive, confirmed to be the recorded one, and was killed.
    pub killed: bool,
    /// Whether a process group with the recorded id was alive but could not be confirmed to be the
    /// recorded one. It was not signalled; if it is the command's, it is still running.
    pub left_running: bool,
    /// The exit code its status file holds: the command itself had exited.
    pub exit_code: Option<i32>,
    /// Its output file.
    pub out_path: PathBuf,
}

impl Leftover {
    /// Whether the command ended by itself while no daemon watched it: nothing of its group was left
    /// and its status file holds its exit code. Its output and status files are then kept.
    pub fn ended_by_itself(&self) -> bool {
        !self.killed && !self.left_running && self.exit_code.is_some()
    }
}

/// The exit code a command's status file holds: the number the wrapper writes last, after the command
/// has exited. `None` when the file is missing, empty (the command was stopped before it could be
/// written) or holds something else.
fn exit_code_in(path: &Path) -> Option<i32> {
    let text = std::fs::read_to_string(path).ok()?;
    let last = text.trim().lines().next_back()?.trim().parse::<i32>().ok()?;
    (0..=255).contains(&last).then_some(last)
}

/// Kills what an earlier daemon left running in the jobs directory `dir` (only process groups whose
/// identity is confirmed), removes every pid record found there, keeps the output and status files of a
/// command that ended by itself (see [`Leftover::ended_by_itself`]) for its session to take, removes
/// those of every other command, and logs each one. Records written by this process itself are left
/// alone. `JobTable::new` does this for its directory; a caller may also run it for a directory no
/// table is created for, for example for every session at start.
pub fn clear_leftovers(dir: &Path) -> Vec<Leftover> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut found = Vec::new();
    for path in entries.flatten().map(|e| e.path()) {
        let Some(id) = path.file_stem().and_then(|s| s.to_str()).filter(|s| id_number(s).is_some()).map(str::to_string)
        else {
            continue;
        };
        if path.extension().and_then(|e| e.to_str()) != Some("pid") {
            continue;
        }
        let record = proc::read_pid_record(&path);
        // This process's own command belongs to a table of it that is still winding down, not to a crash.
        if record.as_ref().is_some_and(proc::PidRecord::is_ours) {
            continue;
        }
        let (pid, group) = match record {
            Some(record) => (record.pid, proc::kill_recorded_group(&record)),
            None => (0, RecordedGroup::Gone),
        };
        // Read after the group was dealt with: once nothing of it is left, the status file is final.
        let (out_path, status_path) = (dir.join(format!("{id}.out")), dir.join(format!("{id}.status")));
        let exit_code = exit_code_in(&status_path);
        let left = Leftover {
            id,
            pid,
            killed: group == RecordedGroup::Killed,
            left_running: group == RecordedGroup::Unconfirmed,
            exit_code,
            out_path,
        };
        // The group is never probed again: its id may be reused from now on.
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.owner", status_path.display()));
        if !left.ended_by_itself() {
            let _ = std::fs::remove_file(&left.out_path);
            let _ = std::fs::remove_file(&status_path);
        }
        if left.left_running {
            tracing::warn!(
                job = %left.id,
                pid,
                "a previous daemon's command in {}: process group {pid} is alive but could not be confirmed to be that command; it was not signalled and may still be running",
                dir.display()
            );
        } else if left.ended_by_itself() {
            tracing::warn!(job = %left.id, pid, exit_code, "a previous daemon's command in {} ended by itself; its output is kept for its session", dir.display());
        } else {
            tracing::warn!(job = %left.id, pid, killed = left.killed, "cleared a previous daemon's command in {}", dir.display());
        }
        found.push(left);
    }
    found.sort_by_key(|l| id_order(&l.id));
    found
}

/// Adds a clause to a `detail` sentence.
fn add_detail(detail: &mut String, clause: &str) {
    if !detail.is_empty() {
        detail.push_str("; ");
    }
    detail.push_str(clause);
}

/// Stores the first `max` bytes of the output file `path` as a job's complete output; `None` when that
/// failed. What needs saying about it (the rest discarded, the failure) is added to `detail`.
fn store_output(blobs: &BlobStore, path: &Path, max: u64, detail: &mut String) -> Option<BlobRef> {
    let total = file_len(path);
    if total > max {
        add_detail(
            detail,
            &format!("the output was {total} bytes; only the first {max} bytes were stored and the rest was discarded"),
        );
    }
    match read_from(path, 0, max).and_then(|raw| crate::view::store_text(blobs, &raw).map(|(b, _)| b)) {
        Ok(b) => Some(b),
        Err(e) => {
            add_detail(
                detail,
                &format!(
                    "the complete output could not be stored ({e}); it is left for the operator in {}, which the session cannot read, so run the command again if you need it",
                    path.display()
                ),
            );
            None
        }
    }
}

/// What a job of an earlier daemon that ended by itself while no daemon watched it left behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndedLeftover {
    pub exit_code: i32,
    /// Its output, stored as a settled job's is. `None` only when storing failed.
    pub output: Option<BlobRef>,
    /// What needs saying about the output (the rest discarded past the limit, storing failed), or empty.
    pub detail: String,
}

/// The highest job number among the files in `dir` (0 when there are none).
fn highest_id(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    entries.flatten().filter_map(|e| id_number(e.path().file_stem()?.to_str()?)).max().unwrap_or(0)
}

pub struct JobTable {
    dir: PathBuf,
    blobs: BlobStore,
    events: UnboundedSender<JobEvent>,
    max_output_bytes: u64,
    max_memory_bytes: Mutex<Option<u64>>,
    inner: Mutex<Inner>,
    leftovers: Vec<Leftover>,
}

#[derive(Default)]
struct Inner {
    /// The number of the last id handed out.
    last: u64,
    jobs: Vec<Arc<Shared>>,
}

fn unknown(id: &str, known: &[String]) -> String {
    if known.is_empty() {
        format!("There is no job `{id}`: no background job has been started in this session. Start one with bash and `background: true`.")
    } else {
        format!("There is no job `{id}`. The jobs of this session are: {}. Call the tool again with one of them (job_list shows their state).", known.join(", "))
    }
}

impl JobTable {
    pub fn new(dir: PathBuf, blobs: BlobStore, events: UnboundedSender<JobEvent>, max_output_bytes: u64) -> JobTable {
        // Ids with files in the directory (a previous daemon's, or a winding-down table's) are not handed out again.
        let last = highest_id(&dir);
        let leftovers = clear_leftovers(&dir);
        JobTable {
            dir,
            blobs,
            events,
            max_output_bytes,
            max_memory_bytes: Mutex::new(proc::default_max_memory_bytes()),
            inner: Mutex::new(Inner { last, jobs: Vec::new() }),
            leftovers,
        }
    }

    /// Builder setting an optional process-group resident memory limit in bytes for jobs registered on
    /// this table (and foreground commands using this table's context).
    pub fn with_max_memory_bytes(self, max_memory_bytes: Option<u64>) -> JobTable {
        *lock(&self.max_memory_bytes) = max_memory_bytes;
        self
    }

    /// Update the optional process-group resident memory limit in bytes for subsequent jobs/commands.
    pub fn set_max_memory_bytes(&self, max_memory_bytes: Option<u64>) {
        *lock(&self.max_memory_bytes) = max_memory_bytes;
    }

    /// Current optional process-group resident memory limit in bytes.
    pub fn max_memory_bytes(&self) -> Option<u64> {
        *lock(&self.max_memory_bytes)
    }

    /// The commands of a previous daemon found when this table was created (and cleared).
    pub fn leftovers(&self) -> &[Leftover] {
        &self.leftovers
    }

    /// The output and status files of job `id` of an earlier daemon, when it may be read as over: it is
    /// not this table's, and no pid record says that a process (of this daemon: the sweep removed the
    /// earlier one's) may still be running it.
    fn left_files(&self, id: &str) -> Option<(PathBuf, PathBuf)> {
        if id_number(id).is_none() || lock(&self.inner).jobs.iter().any(|j| lock(&j.st).info.id == id) {
            return None;
        }
        let out = self.dir.join(format!("{id}.out"));
        (!proc::pid_path(&out).exists()).then(|| (out, self.dir.join(format!("{id}.status"))))
    }

    /// How job `id` of an earlier daemon ended, when it ended by itself while no daemon watched it: its
    /// status file holds its exit code (see the module contract). Its output is stored on each call.
    pub fn ended_while_down(&self, id: &str) -> Option<EndedLeftover> {
        let (out, status) = self.left_files(id)?;
        let exit_code = exit_code_in(&status)?;
        let mut detail = String::new();
        let output = store_output(&self.blobs, &out, self.max_output_bytes, &mut detail);
        Some(EndedLeftover { exit_code, output, detail })
    }

    /// Removes the output and status files of job `id` of an earlier daemon, once its session has
    /// recorded how it ended. Its id is still not handed out again.
    pub fn discard(&self, id: &str) {
        if let Some((out, status)) = self.left_files(id) {
            let _ = std::fs::remove_file(out);
            let _ = std::fs::remove_file(status);
        }
    }

    /// The next id will be `j{n+1}` (never lower than ids already handed out).
    pub async fn resume_from(&self, n: u64) {
        let mut inner = lock(&self.inner);
        inner.last = inner.last.max(n);
    }

    /// The next id and the paths of its output and status files.
    pub async fn allocate(&self) -> std::io::Result<(String, PathBuf, PathBuf)> {
        ferret_core::config::ensure_private_dir(&self.dir)?;
        let mut inner = lock(&self.inner);
        inner.last = inner.last.saturating_add(1);
        let id = format!("j{}", inner.last);
        let out = self.dir.join(format!("{id}.out"));
        let status = self.dir.join(format!("{id}.status"));
        Ok((id, out, status))
    }

    pub async fn register(&self, id: &str, call_id: &CallId, command: &str, running: Running) -> JobInfo {
        self.register_from(id, call_id, command, running, 0).await
    }

    /// Like [`JobTable::register`], for a job whose first `read_from` bytes of output the model has
    /// already been shown: the first `job_wait` starts after them.
    pub async fn register_from(
        &self,
        id: &str,
        call_id: &CallId,
        command: &str,
        running: Running,
        read_from: u64,
    ) -> JobInfo {
        self.register_watched(id, call_id, command, running, read_from, None).await
    }

    /// Like [`JobTable::register_from`], and the output from `read_from` on is watched for `watch`
    /// (see "Watched output" in the module contract).
    pub async fn register_watched(
        &self,
        id: &str,
        call_id: &CallId,
        command: &str,
        mut running: Running,
        read_from: u64,
        watch: Option<Watch>,
    ) -> JobInfo {
        // From here on the table (its watcher and its Drop) is responsible for the group.
        running.disarm();
        if let Some(limit) = self.max_memory_bytes() {
            running.set_max_memory_bytes(Some(limit));
        }
        // A command that has already exited and left processes behind (bash hands those over) is known
        // as such from the start, not only once the watcher has looked.
        let leader = running.poll().filter(|_| running.group_alive());
        let info = JobInfo {
            id: id.to_string(),
            call_id: call_id.clone(),
            command: command.to_string(),
            pid: running.pid,
            started_ms: running.started_ms,
            out_path: running.out_path.clone(),
            exit_path: running.exit_path.clone(),
            state: JobState::Running,
            output_bytes: running.output_len(),
        };
        let (ended, _) = tokio::sync::watch::channel(false);
        let shared = Arc::new(Shared {
            st: Mutex::new(St {
                info: info.clone(),
                read_pos: read_from,
                ended_ms: None,
                blob: None,
                leader,
                detail: None,
                watching: watch.as_ref().map(|w| w.pattern().to_string()),
            }),
            ended,
            stop: CancellationToken::new(),
            grace: Mutex::new(Duration::from_secs(5)),
            why: Mutex::new(String::new()),
            limit: self.max_output_bytes,
        });
        {
            let mut inner = lock(&self.inner);
            if let Some(n) = id_number(id) {
                inner.last = inner.last.max(n);
            }
            inner.jobs.push(shared.clone());
        }
        let _ = self.events.send(JobEvent::Registered(info.clone()));
        let scanner = watch.map(|watch| Scanner {
            watch,
            path: info.out_path.clone(),
            limit: self.max_output_bytes,
            scanned: read_from,
            floor: read_from,
            pending: None,
            last_report: None,
            reports: 0,
        });
        tokio::spawn(self::watch(
            shared,
            running,
            self.blobs.clone(),
            self.events.clone(),
            self.max_output_bytes,
            scanner,
        ));
        info
    }

    /// The pattern a running job's output is watched for, while its watch can still report. `None`
    /// for a job that is not watched, has settled or has had its last report, and for an unknown id.
    pub fn watching(&self, id: &str) -> Option<String> {
        let j = self.find(id).ok()?;
        let st = lock(&j.st);
        st.ended_ms.is_none().then(|| st.watching.clone()).flatten()
    }

    fn find(&self, id: &str) -> Result<Arc<Shared>, String> {
        let inner = lock(&self.inner);
        if let Some(j) = inner.jobs.iter().find(|j| lock(&j.st).info.id == id) {
            return Ok(j.clone());
        }
        let mut ids: Vec<(u64, String)> = inner.jobs.iter().map(|j| id_order(&lock(&j.st).info.id)).collect();
        ids.sort();
        let known: Vec<String> = ids.into_iter().map(|(_, i)| i).collect();
        Err(unknown(id, &known))
    }

    /// All jobs, in id order.
    pub async fn list(&self) -> Vec<JobInfo> {
        let jobs: Vec<Arc<Shared>> = lock(&self.inner).jobs.clone();
        let mut out: Vec<JobInfo> = jobs.iter().map(|j| snapshot(j)).collect();
        out.sort_by_key(|i| id_order(&i.id));
        out
    }

    /// Milliseconds the job ran (so far, while it is running). `None` for an unknown id.
    pub fn elapsed_ms(&self, id: &str) -> Option<u64> {
        let j = self.find(id).ok()?;
        let st = lock(&j.st);
        Some(st.ended_ms.unwrap_or_else(now_ms).saturating_sub(st.info.started_ms))
    }

    /// The stored complete output of a job that has settled (`None` while it runs or when storing failed).
    pub fn output_blob(&self, id: &str) -> Option<BlobRef> {
        let j = self.find(id).ok()?;
        let blob = lock(&j.st).blob.clone();
        blob
    }

    /// The status of the job's own command from the moment it has exited while other processes of its
    /// group go on (`None` before that, when it left nothing behind, and for an unknown id). The job is
    /// still running then, and will settle with this status.
    pub fn leader_status(&self, id: &str) -> Option<Ended> {
        let j = self.find(id).ok()?;
        let leader = lock(&j.st).leader.clone();
        leader
    }

    /// Why a settled job ended, when that needs saying: the `detail` of its `Settled` event (output
    /// limit, discarded output, storage failure). `None` while it runs, when there is nothing to say,
    /// and for an unknown id.
    pub fn detail(&self, id: &str) -> Option<String> {
        let j = self.find(id).ok()?;
        let detail = lock(&j.st).detail.clone();
        detail
    }

    pub async fn peek(&self, id: &str) -> Result<JobView, String> {
        let j = self.find(id)?;
        Ok(view_of(&j))
    }

    pub async fn wait(&self, id: &str, timeout: Duration, cancel: &CancellationToken) -> Result<JobView, String> {
        let j = self.find(id)?;
        let mut rx = j.ended.subscribe();
        tokio::select! {
            _ = rx.wait_for(|ended| *ended) => {}
            () = tokio::time::sleep(timeout) => {}
            () = cancel.cancelled() => {}
        }
        Ok(view_of(&j))
    }

    pub async fn kill(&self, id: &str, grace: Duration) -> Result<JobView, String> {
        let j = self.find(id)?;
        stop(&j, grace, "").await;
        Ok(view_of(&j))
    }

    /// Stops every running job at once and returns when each has settled.
    pub async fn kill_all(&self, grace: Duration) {
        self.kill_all_because(grace, "").await;
    }

    /// Like [`JobTable::kill_all`]; a job it stops settles with `why` (a clause such as "stopped by …")
    /// as the `detail` of its `Settled` event.
    pub async fn kill_all_because(&self, grace: Duration, why: &str) {
        let jobs: Vec<Arc<Shared>> = lock(&self.inner).jobs.clone();
        futures_util::future::join_all(jobs.iter().map(|j| stop(j, grace, why))).await;
    }
}

impl Drop for JobTable {
    /// A table that goes away takes its running jobs with it.
    fn drop(&mut self) {
        let jobs: Vec<Arc<Shared>> = lock(&self.inner).jobs.clone();
        for j in jobs {
            let st = lock(&j.st);
            if st.ended_ms.is_none() {
                *lock(&j.grace) = Duration::ZERO;
                j.stop.cancel();
                // The same identity check as at restart: never an unchecked numeric pid.
                if let Some(record) = proc::read_pid_record(&proc::pid_path(&st.info.out_path)) {
                    proc::kill_recorded_group(&record);
                }
            }
        }
    }
}

async fn stop(j: &Arc<Shared>, grace: Duration, why: &str) {
    let mut rx = j.ended.subscribe();
    if *rx.borrow() {
        return;
    }
    *lock(&j.grace) = grace;
    if !why.is_empty() {
        *lock(&j.why) = why.to_string();
    }
    j.stop.cancel();
    let _ = tokio::time::timeout(grace + KILL_REPORT_SLACK, rx.wait_for(|ended| *ended)).await;
}

fn snapshot(j: &Shared) -> JobInfo {
    let mut st = lock(&j.st);
    if st.ended_ms.is_none() {
        st.info.output_bytes = file_len(&st.info.out_path);
    }
    st.info.clone()
}

/// The output written since the last look; advances the read position.
fn view_of(j: &Shared) -> JobView {
    let mut st = lock(&j.st);
    if st.ended_ms.is_none() {
        st.info.output_bytes = file_len(&st.info.out_path);
    }
    let from = st.read_pos;
    let new_output = read_from(&st.info.out_path, from, j.limit).unwrap_or_default();
    st.read_pos = from.saturating_add(new_output.len() as u64);
    JobView { info: st.info.clone(), new_output, from }
}

/// The watch of one job's output: where it has looked, and what it has yet to report.
struct Scanner {
    watch: Watch,
    path: PathBuf,
    /// Nothing past this many bytes of output is looked at.
    limit: u64,
    /// The output before this offset has been looked at.
    scanned: u64,
    /// No stored part reaches back before this offset.
    floor: u64,
    /// Where the part of the next report starts, and when its first matching line was seen.
    pending: Option<(u64, Instant)>,
    last_report: Option<Instant>,
    reports: u32,
}

/// What one look found to report.
struct Found {
    output: Option<BlobRef>,
    from: u64,
    lines: Vec<(u64, String)>,
    matches: u64,
    last: bool,
}

impl Scanner {
    /// Whether the watch has made its last report.
    fn over(&self) -> bool {
        self.reports >= self.watch.max_reports
    }

    /// Look at the output written since the last look and report what is due. `last`: the job has
    /// ended, so an unfinished line is a line and a match is due at once.
    fn look(&mut self, blobs: &BlobStore, last: bool) -> Option<Found> {
        if self.over() {
            return None;
        }
        self.find(last);
        let (_, seen) = self.pending?;
        let due =
            last || (seen.elapsed() >= MATCH_SETTLE && self.last_report.is_none_or(|t| t.elapsed() >= self.watch.gap));
        if due {
            self.report(blobs, last)
        } else {
            None
        }
    }

    /// Advance over whole lines until one matches (which starts the part of the next report) or there
    /// is nothing more to read.
    fn find(&mut self, last: bool) {
        let end = file_len(&self.path).min(self.limit);
        let mut chunks = SCAN_CHUNKS;
        while self.pending.is_none() && self.scanned < end && chunks > 0 {
            chunks -= 1;
            let upto = end.min(self.scanned.saturating_add(SCAN_CHUNK));
            let Ok(raw) = read_from(&self.path, self.scanned, upto) else { return };
            // A line that has not ended is left for the next look, unless there will be none or it is
            // longer than a chunk.
            let whole = match raw.iter().rposition(|b| *b == b'\n') {
                Some(i) => i + 1,
                None if last || raw.len() as u64 >= SCAN_CHUNK => raw.len(),
                None => return,
            };
            let Some(lines) = raw.get(..whole).filter(|l| !l.is_empty()) else { return };
            if let Some(offset) = first_match(&self.watch.pattern, lines) {
                let at = self.scanned.saturating_add(offset);
                self.pending = Some((self.context_start(at), Instant::now()));
            }
            self.scanned = self.scanned.saturating_add(whole as u64);
        }
    }

    /// The start of the line `MATCH_CONTEXT_LINES` lines before the line that starts at `at`, as far
    /// as those lines begin after `floor` and within `MATCH_CONTEXT_BYTES`.
    fn context_start(&self, at: u64) -> u64 {
        let from = at.saturating_sub(MATCH_CONTEXT_BYTES).max(self.floor);
        if from >= at {
            return at;
        }
        let Ok(before) = read_from(&self.path, from, at) else { return at };
        // Where lines start in `before`. What precedes its first line break is the end of a line that
        // began earlier, unless `from` is where an earlier part ended.
        let mut starts: Vec<u64> = Vec::new();
        if from == self.floor {
            starts.push(from);
        }
        starts.extend(
            before.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(i, _)| from.saturating_add(i as u64 + 1)),
        );
        starts.retain(|s| *s < at);
        let keep = starts.len().saturating_sub(MATCH_CONTEXT_LINES);
        starts.get(keep).copied().unwrap_or(at)
    }

    /// Store the part that starts at the pending offset and say which of its lines match. The next
    /// look starts where the part ends.
    fn report(&mut self, blobs: &BlobStore, last: bool) -> Option<Found> {
        let (start, _) = self.pending.take()?;
        let end = file_len(&self.path).min(self.limit);
        let upto = end.min(start.saturating_add(MATCH_PART_MAX_BYTES));
        let raw = read_from(&self.path, start, upto).ok()?;
        let whole = match raw.iter().rposition(|b| *b == b'\n') {
            Some(i) if !(last && upto == end) => i + 1,
            _ => raw.len(),
        };
        let part = raw.get(..whole)?;
        let part_end = start.saturating_add(whole as u64);
        let normalized = normalize(part);
        let mut lines = Vec::new();
        let mut matches = 0u64;
        let stored_text: String;
        let body_for_blob: &[u8] = if !normalized.binary {
            for (n, line) in normalized.text.split('\n').enumerate() {
                if self.watch.pattern.is_match(line) {
                    matches += 1;
                    if lines.len() < MATCH_LINES_MAX {
                        lines.push((n as u64 + 1, line.to_string()));
                    }
                }
            }
            normalized.text.as_bytes()
        } else {
            // Context lines or trailing bytes pushed the whole part over `looks_binary`; keep the
            // confirmed match by evaluating each line individually instead of dropping `Found`.
            let raw_lines: Vec<&[u8]> = part.split(|b| *b == b'\n').collect();
            let mut rendered = Vec::with_capacity(raw_lines.len());
            let mut line_binary = Vec::with_capacity(raw_lines.len());
            for (n, raw_line) in raw_lines.iter().enumerate() {
                let line_norm = normalize(raw_line);
                line_binary.push(line_norm.binary);
                if !line_norm.binary && self.watch.pattern.is_match(&line_norm.text) {
                    matches += 1;
                    if lines.len() < MATCH_LINES_MAX {
                        lines.push((n as u64 + 1, line_norm.text.clone()));
                    }
                }
                rendered.push(line_norm.text);
            }
            if matches == 0 {
                // Even the confirmed line may have had a stray NUL/control byte that passed in a
                // larger `find` chunk; fall back to lossless-line sanitization for those lines.
                for (n, (raw_line, is_bin)) in raw_lines.iter().zip(line_binary).enumerate() {
                    if !is_bin {
                        continue;
                    }
                    let text = sanitized_line(raw_line);
                    if self.watch.pattern.is_match(&text) {
                        matches += 1;
                        if lines.len() < MATCH_LINES_MAX {
                            lines.push((n as u64 + 1, text.clone()));
                        }
                        if let Some(slot) = rendered.get_mut(n) {
                            *slot = text;
                        }
                    }
                }
            }
            stored_text = rendered.join("\n");
            stored_text.as_bytes()
        };
        if matches == 0 {
            return None;
        }
        self.scanned = part_end;
        self.floor = part_end;
        let output = match blobs.put_bytes(body_for_blob) {
            Ok(stored) => Some(stored),
            Err(e) => {
                tracing::warn!("a matching part of the output {} was not stored: {e}", self.path.display());
                None
            }
        };
        self.reports = self.reports.saturating_add(1);
        self.last_report = Some(Instant::now());
        Some(Found { output, from: start, lines, matches, last: self.over() })
    }
}

/// Sanitize one raw line (without `\n`) the way `admit::normalize` treats text lines, used only as
/// a fallback when a confirmed `wake_on` match lies in a part whose whole-slice heuristic saw binary.
fn sanitized_line(raw: &[u8]) -> String {
    let decoded = String::from_utf8_lossy(raw);
    let mut l = decoded.trim_end_matches('\r');
    if let Some(p) = l.rfind('\r') {
        l = l.get(p + 1..).unwrap_or("");
    }
    let mut out = String::with_capacity(l.len());
    for ch in l.chars() {
        if (ch < ' ' && ch != '\t') || ch == '\u{7f}' {
            out.push_str(&format!("\\x{:02x}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// The byte offset, in `lines`, of the first line that matches once normalised. Normalising keeps
/// line breaks where they are, so the line with the same number is the one.
fn first_match(pattern: &Regex, lines: &[u8]) -> Option<u64> {
    let normalized = normalize(lines);
    if normalized.binary {
        return None;
    }
    let index = normalized.text.split('\n').position(|line| pattern.is_match(line))?;
    let mut offset = 0u64;
    for (n, line) in lines.split(|b| *b == b'\n').enumerate() {
        if n == index {
            return Some(offset);
        }
        offset = offset.saturating_add(line.len() as u64 + 1);
    }
    Some(0)
}

/// One look of `scanner`, off the async workers; what it found is sent. A look that panics ends the watch.
async fn look(
    shared: &Shared,
    scanner: &mut Option<Scanner>,
    blobs: &BlobStore,
    events: &UnboundedSender<JobEvent>,
    last: bool,
) {
    let Some(mut s) = scanner.take() else { return };
    let store = blobs.clone();
    let looked = tokio::task::spawn_blocking(move || {
        let found = s.look(&store, last);
        (s, found)
    })
    .await;
    let Ok((s, found)) = looked else {
        lock(&shared.st).watching = None;
        return;
    };
    if let Some(found) = found {
        if found.last {
            lock(&shared.st).watching = None;
        }
        let _ = events.send(JobEvent::Matched(JobMatch {
            info: snapshot(shared),
            pattern: s.watch.pattern().to_string(),
            output: found.output,
            from: found.from,
            lines: found.lines,
            matches: found.matches,
            last: found.last,
            running: !last,
        }));
    }
    *scanner = Some(s);
}

/// `Running::wait` (or `wait_group`), looking at the output of a watched job every `SCAN_EVERY` meanwhile.
async fn wait_looking(
    running: &mut Running,
    shared: &Shared,
    whole_group: bool,
    max_output_bytes: u64,
    scanner: &mut Option<Scanner>,
    blobs: &BlobStore,
    events: &UnboundedSender<JobEvent>,
) -> WaitEnd {
    loop {
        let every = scanner.as_ref().filter(|s| !s.over()).map(|_| SCAN_EVERY);
        let end = if whole_group {
            running.wait_group(&shared.stop, every, max_output_bytes).await
        } else {
            running.wait(&shared.stop, every, max_output_bytes).await
        };
        if end != WaitEnd::Deadline || every.is_none() {
            return end;
        }
        look(shared, scanner, blobs, events, false).await;
    }
}

/// Owns the process until it is over, then stores the output and reports, once.
async fn watch(
    shared: Arc<Shared>,
    mut running: Running,
    blobs: BlobStore,
    events: UnboundedSender<JobEvent>,
    max_output_bytes: u64,
    mut scanner: Option<Scanner>,
) {
    let mut detail = String::new();
    // The leader's status is the job's and is known when the leader exits; the job is over only when
    // its group is empty.
    let mut end = wait_looking(&mut running, &shared, false, max_output_bytes, &mut scanner, &blobs, &events).await;
    let mut leader = None;
    if let WaitEnd::Ended(e) = &end {
        if running.group_alive() {
            leader = Some(e.clone());
            lock(&shared.st).leader = leader.clone();
            end = wait_looking(&mut running, &shared, true, max_output_bytes, &mut scanner, &blobs, &events).await;
        }
    }
    // A job that ended by itself may have written a matching line since the last look.
    if matches!(end, WaitEnd::Ended(_)) {
        look(&shared, &mut scanner, &blobs, &events, true).await;
    }
    let state = match end {
        WaitEnd::Ended(Ended::TrackingFailed(error)) => {
            detail = error.clone();
            JobState::Ended(Ended::TrackingFailed(error))
        }
        WaitEnd::Ended(e) => JobState::Ended(e),
        WaitEnd::Cancelled | WaitEnd::Deadline => {
            let grace = *lock(&shared.grace);
            // A command that ignores TERM does not get to write past the limit during the grace period.
            match running.terminate_within(grace, max_output_bytes).await {
                Ended::TrackingFailed(error) => {
                    detail = error.clone();
                    JobState::Ended(Ended::TrackingFailed(error))
                }
                _ => {
                    detail = std::mem::take(&mut *lock(&shared.why));
                    JobState::Killed
                }
            }
        }
        WaitEnd::TooMuchOutput => {
            detail = format!("stopped by the harness: the output passed the limit of {max_output_bytes} bytes");
            // No grace: a command that ignores TERM would otherwise keep writing.
            match running.kill().await {
                Ended::TrackingFailed(error) => {
                    detail.push_str(&format!("; {error}"));
                    JobState::Ended(Ended::TrackingFailed(error))
                }
                _ => JobState::Killed,
            }
        }
        WaitEnd::TooMuchMemory { measured_bytes, limit_bytes } => {
            detail = proc::memory_limit_fact(measured_bytes, limit_bytes);
            let grace = *lock(&shared.grace);
            match running.terminate_within(grace, max_output_bytes).await {
                Ended::TrackingFailed(error) => {
                    detail.push_str(&format!("; {error}"));
                    JobState::Ended(Ended::TrackingFailed(error))
                }
                _ => JobState::Killed,
            }
        }
    };
    // A job whose own command had exited keeps that status: only what it left running was stopped.
    let state = match (state, leader) {
        (JobState::Killed, Some(e)) => {
            let how = if detail.is_empty() { "stopped".to_string() } else { std::mem::take(&mut detail) };
            detail = format!(
                "the command itself had already exited ({}); the processes it left running were {how}",
                e.outcome()
            );
            JobState::Ended(e)
        }
        (state, _) => state,
    };
    // Only a complete group has final output. A failed ownership/inspection check is reported as
    // a failure, with the available snapshot and its explicit detail, rather than a successful kill.
    let path = lock(&shared.st).info.out_path.clone();
    // A group that could not be confirmed stopped may still be running: its pid record (and the owner marker
    // that goes with it) stay, so the next start of the daemon can still find and stop it.
    if !matches!(state, JobState::Ended(Ended::TrackingFailed(_))) {
        let _ = std::fs::remove_file(proc::pid_path(&path));
        running.remove_owner();
    }
    let output = store_output(&blobs, &path, max_output_bytes, &mut detail);
    let info = {
        let mut st = lock(&shared.st);
        st.info.state = state;
        st.info.output_bytes = file_len(&path);
        st.ended_ms = Some(now_ms());
        st.blob = output.clone();
        st.detail = (!detail.is_empty()).then(|| detail.clone());
        st.info.clone()
    };
    let _ = events.send(JobEvent::Settled { info, output, detail });
    shared.ended.send_replace(true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::{spawn, Spawn};
    use crate::sandbox::Sandbox;
    use ferret_core::config::{SandboxCfg, SandboxMode};
    use tokio::sync::mpsc::{error::TryRecvError, UnboundedReceiver};

    struct Fx {
        _dir: tempfile::TempDir,
        root: PathBuf,
        sb: Sandbox,
        table: JobTable,
        rx: UnboundedReceiver<JobEvent>,
        blobs: BlobStore,
    }

    fn fx_with(max_output: u64) -> Fx {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        for d in ["ws", "tmp", "home"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        let cfg = SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() };
        let sb = Sandbox::new(&cfg, &root.join("ws"), &root.join("tmp"), &root.join("home"), None).expect("sandbox");
        let blobs = BlobStore::open(root.join("home/blobs")).expect("blobs");
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let table = JobTable::new(root.join("home/jobs"), blobs.clone(), tx, max_output);
        Fx { _dir: dir, root, sb, table, rx, blobs }
    }

    fn fx() -> Fx {
        fx_with(1 << 20)
    }

    impl Fx {
        async fn start(&self, script: &str) -> JobInfo {
            self.start_from(script, 0).await
        }

        async fn start_from(&self, script: &str, read_from: u64) -> JobInfo {
            let (id, out_path, exit_path) = self.table.allocate().await.expect("allocate");
            let env = [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")]
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let spec = Spawn { script: script.to_string(), cwd: self.root.clone(), env, out_path, exit_path };
            let running = spawn(&self.sb, &spec).expect("spawn");
            self.table.register_from(&id, &CallId::from("call-1"), script, running, read_from).await
        }

        /// A job whose output from `read_from` on is watched for `pattern`.
        async fn start_watched(
            &self,
            script: &str,
            pattern: &str,
            gap: Duration,
            reports: u32,
            read_from: u64,
        ) -> JobInfo {
            let (id, out_path, exit_path) = self.table.allocate().await.expect("allocate");
            let env = [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")]
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let spec = Spawn { script: script.to_string(), cwd: self.root.clone(), env, out_path, exit_path };
            let running = spawn(&self.sb, &spec).expect("spawn");
            let watch = Watch::new(pattern, gap, reports).expect("watch");
            self.table.register_watched(&id, &CallId::from("call-1"), script, running, read_from, Some(watch)).await
        }

        async fn event(&mut self) -> JobEvent {
            tokio::time::timeout(Duration::from_secs(20), self.rx.recv())
                .await
                .expect("event in time")
                .expect("channel open")
        }

        /// The next event, which must be a report of a watch.
        async fn matched(&mut self) -> JobMatch {
            match self.event().await {
                JobEvent::Matched(m) => m,
                other => panic!("expected a match, got {other:?}"),
            }
        }

        fn stored(&self, blob: &BlobRef) -> String {
            String::from_utf8(self.blobs.read_all(&blob.id).expect("read blob")).expect("utf-8")
        }

        /// No further event arrives.
        async fn assert_quiet(&mut self) {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(matches!(self.rx.try_recv(), Err(TryRecvError::Empty)));
        }
    }

    fn never() -> CancellationToken {
        CancellationToken::new()
    }

    fn alive(pid: u32) -> bool {
        // SAFETY: signal 0 only tests for existence.
        unsafe { libc::kill(i32::try_from(pid).expect("pid"), 0) == 0 }
    }

    #[tokio::test]
    async fn a_job_that_finishes_sends_registered_then_settled_once() {
        let mut f = fx();
        let info = f.start("echo hi; echo oops >&2; exit 3").await;
        assert_eq!(info.id, "j1");
        assert_eq!(info.state, JobState::Running);
        let JobEvent::Registered(reg) = f.event().await else { panic!("Registered must come first") };
        assert_eq!(reg.id, "j1");
        let JobEvent::Settled { info, output, detail } = f.event().await else { panic!("Settled must follow") };
        assert_eq!(info.state, JobState::Ended(Ended::Exit(3)));
        assert_eq!(info.state.outcome(), "exit 3");
        assert_eq!(f.stored(&output.expect("stored")), "hi\noops\n");
        assert_eq!(detail, "");
        assert_eq!(info.output_bytes, 8);
        f.assert_quiet().await;
        // Killing it and waiting for it send nothing more.
        f.table.kill("j1", Duration::from_millis(100)).await.expect("kill ended job");
        f.table.wait("j1", Duration::from_millis(10), &never()).await.expect("wait");
        f.assert_quiet().await;
    }

    #[tokio::test]
    async fn a_watched_job_reports_a_matching_line_while_it_runs() {
        let mut f = fx();
        // Twelve lines, then the line, then what the command writes right after it; the job goes on.
        let script = "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do echo line $i; done; \
                      printf '\\033[31mERROR: crash in parser\\033[0m\\n'; echo '  at frame 1'; sleep 30";
        f.start_watched(script, "^ERROR", Duration::from_secs(60), 5, 0).await;
        assert!(matches!(f.event().await, JobEvent::Registered(_)));
        assert_eq!(f.table.watching("j1").as_deref(), Some("^ERROR"));
        let m = f.matched().await;
        assert_eq!(m.info.id, "j1");
        assert_eq!(m.info.state, JobState::Running);
        assert!(m.running && !m.last);
        assert_eq!(m.pattern, "^ERROR");
        // The part starts ten lines before the match and holds what followed it; the escape sequences
        // are gone, which is why `^ERROR` matches.
        assert_eq!(m.from, "line 1\nline 2\n".len() as u64);
        let stored = f.stored(m.output.as_ref().expect("stored"));
        assert!(stored.starts_with("line 3\n"), "{stored}");
        assert!(stored.ends_with("ERROR: crash in parser\n  at frame 1\n"), "{stored}");
        assert_eq!(m.lines, [(11, "ERROR: crash in parser".to_string())]);
        assert_eq!(m.matches, 1);
        // Nothing more while nothing new matches; the job is still there to be killed.
        f.assert_quiet().await;
        f.table.kill("j1", Duration::from_millis(100)).await.expect("kill");
        assert!(matches!(f.event().await, JobEvent::Settled { .. }));
        assert_eq!(f.table.watching("j1"), None);
        f.assert_quiet().await;
    }

    #[tokio::test]
    async fn settlement_waits_for_late_output_after_the_shell_exits() {
        let mut f = fx();
        f.start("(sleep 0.6; echo late) & echo first; exit 7").await;
        let _ = f.event().await;
        let view = f.table.wait("j1", Duration::from_millis(150), &never()).await.expect("first view");
        assert_eq!(view.info.state, JobState::Running);
        assert!(f.table.output_blob("j1").is_none());
        let JobEvent::Settled { info, output, .. } = f.event().await else { panic!("settled") };
        assert_eq!(info.state, JobState::Ended(Ended::Exit(7)));
        assert_eq!(f.stored(&output.expect("output")), "first\nlate\n");
        f.assert_quiet().await;
    }

    #[tokio::test]
    async fn reports_keep_the_gap_and_their_parts_are_disjoint() {
        let mut f = fx();
        // The job writes on only when the test says so, which is after the first report.
        let script = "echo hit 1; while [ ! -e go ]; do sleep 0.05; done; echo hit 2; echo miss; echo hit 3; sleep 30";
        f.start_watched(script, "hit", Duration::from_secs(2), 5, 0).await;
        assert!(matches!(f.event().await, JobEvent::Registered(_)));
        let first = f.matched().await;
        let seen = Instant::now();
        assert_eq!(first.lines, [(1, "hit 1".to_string())]);
        assert_eq!(first.from, 0);
        std::fs::write(f.root.join("go"), "").expect("go");
        // The lines written inside the gap come in one report, once the gap is over.
        let second = f.matched().await;
        assert!(seen.elapsed() >= Duration::from_millis(1800), "reported after {:?}", seen.elapsed());
        assert_eq!(second.from, "hit 1\n".len() as u64);
        assert_eq!(second.lines, [(1, "hit 2".to_string()), (3, "hit 3".to_string())]);
        assert_eq!(second.matches, 2);
        assert_eq!(f.stored(second.output.as_ref().expect("stored")), "hit 2\nmiss\nhit 3\n");
        f.table.kill("j1", Duration::from_millis(100)).await.expect("kill");
        assert!(matches!(f.event().await, JobEvent::Settled { .. }));
    }

    #[tokio::test]
    async fn the_last_report_says_so_and_nothing_follows_it() {
        let mut f = fx();
        let script = "echo hit 1; while [ ! -e go ]; do sleep 0.05; done; echo hit 2; \
                      while [ ! -e go2 ]; do sleep 0.05; done; echo hit 3; sleep 30";
        f.start_watched(script, "hit", Duration::ZERO, 2, 0).await;
        assert!(matches!(f.event().await, JobEvent::Registered(_)));
        assert!(!f.matched().await.last);
        std::fs::write(f.root.join("go"), "").expect("go");
        let second = f.matched().await;
        assert!(second.last);
        assert_eq!(second.lines, [(1, "hit 2".to_string())]);
        assert_eq!(f.table.watching("j1"), None);
        // The third line is written and not reported.
        std::fs::write(f.root.join("go2"), "").expect("go2");
        tokio::time::sleep(Duration::from_millis(2000)).await;
        assert!(matches!(f.rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(f.table.peek("j1").await.expect("peek").new_output.ends_with(b"hit 3\n"));
        f.table.kill("j1", Duration::from_millis(100)).await.expect("kill");
        assert!(matches!(f.event().await, JobEvent::Settled { .. }));
    }

    #[tokio::test]
    async fn a_match_in_the_last_output_is_reported_before_the_job_settles() {
        let mut f = fx();
        // The job ends before a look could have reported the line, which has no line break.
        f.start_watched("echo starting; printf 'FOUND key=abc'", "FOUND", Duration::from_secs(60), 5, 0).await;
        assert!(matches!(f.event().await, JobEvent::Registered(_)));
        let m = f.matched().await;
        assert!(!m.running);
        assert_eq!(m.lines, [(2, "FOUND key=abc".to_string())]);
        assert_eq!(f.stored(m.output.as_ref().expect("stored")), "starting\nFOUND key=abc");
        let JobEvent::Settled { info, .. } = f.event().await else { panic!("Settled must follow") };
        assert_eq!(info.state, JobState::Ended(Ended::Exit(0)));
        f.assert_quiet().await;
    }

    #[tokio::test]
    async fn binary_context_or_trailing_bytes_do_not_drop_a_confirmed_watch_match() {
        let f = fx();
        let out_path = f.root.join("watch-bin.out");
        let watch = Watch::new("^FOUND", Duration::ZERO, 5).expect("watch");
        // Context lines before the match are binary, and trailing bytes after the match are binary too,
        // so `normalize(part).binary` is true even though the matching line itself is plain ASCII.
        std::fs::write(&out_path, b"\x00\x00\x00\x00\n").unwrap();
        let mut scanner = Scanner {
            watch,
            path: out_path.clone(),
            limit: 1 << 20,
            scanned: 0,
            floor: 0,
            pending: None,
            last_report: None,
            reports: 0,
        };
        // First look skips the binary line (advancing `scanned`, keeping `floor == 0`).
        assert!(scanner.look(&f.blobs, false).is_none());
        assert_eq!((scanner.scanned, scanner.floor), (5, 0));
        // Case 1: binary context from `floor` + matching ASCII line (`normalize(part).binary == true`).
        std::fs::write(&out_path, b"\x00\x00\x00\x00\nFOUND key=abc\n").unwrap();
        scanner.scanned = 5;
        scanner.floor = 0;
        let found = scanner.look(&f.blobs, true).expect("binary context must not drop match");
        assert_eq!(found.from, 0);
        assert_eq!(found.lines, [(2, "FOUND key=abc".to_string())]);
        assert_eq!(found.matches, 1);
        let blob = f.stored(found.output.as_ref().expect("stored"));
        assert!(blob.contains("FOUND key=abc"), "{blob}");

        // Case 2: trailing binary bytes written after `find()` set `pending` (plus a stray NUL on the
        // matched line itself that passed `find()`'s larger chunk threshold).
        let out2 = f.root.join("watch-bin2.out");
        let mut padded = vec![b'a'; 180];
        padded.push(b'\n');
        padded.extend_from_slice(b"FOUND\x00key=xyz\n");
        std::fs::write(&out2, &padded).unwrap();
        let mut scanner2 = Scanner {
            watch: Watch::new("^FOUND", Duration::ZERO, 5).expect("watch"),
            path: out2.clone(),
            limit: 1 << 20,
            scanned: 0,
            floor: 0,
            pending: None,
            last_report: None,
            reports: 0,
        };
        // `find()` confirms the match before the trailing binary dump arrives.
        scanner2.find(false);
        assert!(scanner2.pending.is_some());
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().append(true).open(&out2).unwrap();
            file.write_all(&[0u8; 64]).unwrap();
        }
        let found2 = scanner2.look(&f.blobs, true).expect("trailing binary must not drop match");
        assert_eq!(found2.matches, 1);
        assert_eq!(found2.lines[0].1, "FOUND\\x00key=xyz");
    }

    #[tokio::test]
    async fn a_watched_job_that_is_killed_or_never_matches_reports_no_match() {
        let mut f = fx();
        // Killed inside the settle time of its match: no report.
        f.start_watched("echo hit; sleep 30", "hit", Duration::ZERO, 5, 0).await;
        assert!(matches!(f.event().await, JobEvent::Registered(_)));
        f.table.kill("j1", Duration::from_millis(100)).await.expect("kill");
        assert!(matches!(f.event().await, JobEvent::Settled { .. }));
        // Output the model was shown before the job was handed over is not looked at, and what follows
        // does not match: only the end is reported.
        let script = "echo hit; sleep 1; echo other";
        let (id, out_path, exit_path) = f.table.allocate().await.expect("allocate");
        let env =
            [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let spec =
            Spawn { script: script.to_string(), cwd: f.root.clone(), env, out_path: out_path.clone(), exit_path };
        let running = spawn(&f.sb, &spec).expect("spawn");
        while file_len(&out_path) < 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let watch = Watch::new("hit", Duration::ZERO, 5).expect("watch");
        f.table.register_watched(&id, &CallId::from("call-1"), script, running, 4, Some(watch)).await;
        assert!(matches!(f.event().await, JobEvent::Registered(_)));
        assert!(matches!(f.event().await, JobEvent::Settled { .. }));
        f.assert_quiet().await;
    }

    #[test]
    fn a_watch_refuses_a_pattern_it_cannot_use() {
        let gap = Duration::from_secs(1);
        assert!(Watch::new("  ", gap, 1).expect_err("blank").contains("`wake_on` is empty"));
        assert!(Watch::new("(unclosed", gap, 1)
            .expect_err("syntax")
            .contains("is not a regular expression that can be used"));
        assert!(Watch::new("(?=x)y", gap, 1).expect_err("look-around").contains("no look-around"));
        let long = "x".repeat(WATCH_PATTERN_MAX_CHARS + 1);
        assert!(Watch::new(&long, gap, 1).expect_err("long").contains("characters long; the most is 300"));
        let w = Watch::new("(?i)crash|panic", gap, 0).expect("ok");
        assert_eq!(w.pattern(), "(?i)crash|panic");
        assert_eq!(w.max_reports, 1);
    }

    #[tokio::test]
    async fn job_kill_reaches_a_group_whose_shell_already_exited() {
        let mut f = fx();
        let info = f.start("sleep 300 & echo $!; exit 0").await;
        let _ = f.event().await;
        for _ in 0..100 {
            if std::fs::read_to_string(&info.exit_path).unwrap_or_default().trim() == "0" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(std::fs::read_to_string(&info.exit_path).expect("status").trim(), "0");
        let output = std::fs::read_to_string(&info.out_path).expect("pid output");
        let child: u32 = output.trim().parse().expect("descendant pid");
        assert!(alive(child), "the descendant outlives its shell");
        for _ in 0..200 {
            if f.table.leader_status("j1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(f.table.peek("j1").await.expect("peek").info.state, JobState::Running);
        let view = f.table.kill("j1", Duration::from_millis(100)).await.expect("kill descendants");
        // The shell had exited 0 and the job has seen it: that status stays the job's; only what it
        // left running was killed.
        assert_eq!(view.info.state, JobState::Ended(Ended::Exit(0)));
        let JobEvent::Settled { output, .. } = f.event().await else { panic!("settled") };
        assert_eq!(f.stored(&output.expect("stored")), format!("{child}\n"));
        for _ in 0..200 {
            if !alive(child) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!alive(child), "job_kill must stop the descendant");
        f.assert_quiet().await;
    }

    #[tokio::test]
    async fn late_descendant_output_still_triggers_a_job_limit() {
        let mut f = fx_with(2000);
        f.start("(sleep 0.3; head -c 5000 /dev/zero; sleep 300) & exit 0").await;
        let _ = f.event().await;
        let JobEvent::Settled { info, output, detail } = f.event().await else { panic!("settled") };
        // The shell had exited 0: that status stays the job's, and the detail says what was stopped.
        assert_eq!(info.state, JobState::Ended(Ended::Exit(0)));
        assert!(info.output_bytes > 2000);
        assert!(output.is_some());
        assert!(detail.contains("limit of 2000 bytes"));
        f.assert_quiet().await;
    }

    #[tokio::test]
    async fn wait_returns_when_the_job_ends_and_when_the_time_is_up() {
        let f = fx();
        f.start("sleep 0.3; echo done").await;
        let t = std::time::Instant::now();
        let v = f.table.wait("j1", Duration::from_secs(20), &never()).await.expect("wait");
        assert!(t.elapsed() < Duration::from_secs(10));
        assert_eq!(v.info.state, JobState::Ended(Ended::Exit(0)));
        assert_eq!(v.new_output, b"done\n");
        assert_eq!(v.from, 0);
        assert!(f.table.output_blob("j1").is_some());

        f.start("sleep 300").await;
        let t = std::time::Instant::now();
        let v = f.table.wait("j2", Duration::from_millis(200), &never()).await.expect("wait");
        assert!(t.elapsed() >= Duration::from_millis(190) && t.elapsed() < Duration::from_secs(10));
        assert_eq!(v.info.state, JobState::Running);
        assert_eq!(v.info.state.outcome(), "running");
        assert!(v.new_output.is_empty());
        assert!(f.table.output_blob("j2").is_none());

        // A fired cancel token ends the wait; the job keeps running.
        let c = never();
        c.cancel();
        let v = f.table.wait("j2", Duration::from_secs(60), &c).await.expect("wait");
        assert_eq!(v.info.state, JobState::Running);
        f.table.kill_all(Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn successive_waits_return_contiguous_disjoint_output() {
        let f = fx();
        f.start("echo one; sleep 1; echo two; sleep 1; echo three").await;
        let mut got = Vec::new();
        let mut next = 0u64;
        for _ in 0..200 {
            let v = f.table.wait("j1", Duration::from_millis(300), &never()).await.expect("wait");
            assert_eq!(v.from, next, "each view starts where the previous one ended");
            next += v.new_output.len() as u64;
            got.extend_from_slice(&v.new_output);
            if v.info.state != JobState::Running {
                break;
            }
        }
        assert_eq!(String::from_utf8(got).expect("utf-8"), "one\ntwo\nthree\n");
        let v = f.table.peek("j1").await.expect("peek");
        assert!(v.new_output.is_empty());
        assert_eq!(v.from, 14);
        assert_eq!(v.info.output_bytes, 14);
    }

    /// A group that could not be confirmed stopped keeps its pid record, so that a later daemon can still stop it.
    #[tokio::test]
    async fn a_job_that_could_not_be_tracked_keeps_its_pid_record() {
        let mut f = fx();
        let (id, out_path, exit_path) = f.table.allocate().await.expect("allocate");
        let env =
            [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let spec = Spawn {
            script: "sleep 300".into(),
            cwd: f.root.clone(),
            env,
            out_path: out_path.clone(),
            exit_path: exit_path.clone(),
        };
        let mut real = spawn(&f.sb, &spec).expect("spawn");
        let pid = real.pid;
        real.disarm();
        // The watcher is given a record whose owner marker is not the process's: the group cannot be told from a
        // replacement, so it is reported as untracked and never signalled.
        std::fs::write(format!("{}.owner", exit_path.display()), "ferret-owner-someone-else").expect("owner");
        let adopted = Running::adopt(pid, out_path.clone(), exit_path.clone(), 0);
        f.table.register(&id, &CallId::from("call-1"), "sleep 300", adopted).await;
        let settled = loop {
            if let JobEvent::Settled { info, .. } = f.event().await {
                break info;
            }
        };
        assert!(matches!(settled.state, JobState::Ended(Ended::TrackingFailed(_))), "{:?}", settled.state);
        assert!(proc::pid_path(&out_path).exists(), "the pid record of an untracked group was removed");
        assert!(std::path::Path::new(&format!("{}.owner", exit_path.display())).exists());
        // A job that ends properly removes its record.
        let ok = f.start("true").await;
        loop {
            if let JobEvent::Settled { .. } = f.event().await {
                break;
            }
        }
        assert!(!proc::pid_path(&ok.out_path).exists());
        // SAFETY: kill(2) takes plain integers; the group is the test's own.
        unsafe { libc::kill(-i32::try_from(pid).expect("pid"), libc::SIGKILL) };
    }

    #[tokio::test]
    async fn registered_from_skips_what_was_shown() {
        let f = fx();
        f.start_from("echo shown; echo rest", 6).await;
        let v = f.table.wait("j1", Duration::from_secs(20), &never()).await.expect("wait");
        assert_eq!((v.from, v.new_output.as_slice()), (6, b"rest\n".as_slice()));
    }

    #[tokio::test]
    async fn kill_stops_the_job_and_everything_it_started() {
        let mut f = fx();
        let info = f.start("sleep 300 & sleep 300 & echo started; wait").await;
        let _ = f.event().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let v = f.table.kill("j1", Duration::from_secs(2)).await.expect("kill");
        assert_eq!(v.info.state, JobState::Killed);
        assert_eq!(v.info.state.outcome(), "killed");
        assert!(!alive(info.pid));
        let JobEvent::Settled { info, output, .. } = f.event().await else { panic!("Settled") };
        assert_eq!(info.state, JobState::Killed);
        assert_eq!(f.stored(&output.expect("stored")), "started\n");
        // The group is gone, not just its leader.
        // SAFETY: signal 0 only tests for existence.
        assert_ne!(unsafe { libc::kill(-i32::try_from(info.pid).expect("pid"), 0) }, 0);
        f.assert_quiet().await;
        // Killing it again is not an error.
        let v = f.table.kill("j1", Duration::from_millis(100)).await.expect("kill again");
        assert_eq!(v.info.state, JobState::Killed);
    }

    async fn gone(pid: i32) -> bool {
        for _ in 0..200 {
            // SAFETY: signal 0 only tests for existence.
            if unsafe { libc::kill(pid, 0) } != 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    }

    async fn child_pid(path: &Path) -> i32 {
        for _ in 0..200 {
            if let Some(p) = std::fs::read_to_string(path).ok().and_then(|t| t.trim().parse().ok()) {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no pid in {}", path.display());
    }

    /// Waits until the table knows that the job's own command has exited, and returns its status.
    async fn leader_exit(f: &Fx, id: &str) -> Ended {
        for _ in 0..400 {
            if let Some(e) = f.table.leader_status(id) {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the command of {id} was never seen to exit");
    }

    #[tokio::test]
    async fn a_job_stays_running_while_a_child_of_its_group_runs() {
        let mut f = fx();
        f.start("sleep 3 & echo leader-done; exit 7").await;
        let _ = f.event().await;
        // The leader is gone within milliseconds; the job is not over, but how its command ended is known.
        assert_eq!(leader_exit(&f, "j1").await, Ended::Exit(7));
        let v = f.table.peek("j1").await.expect("peek");
        assert_eq!(v.info.state, JobState::Running);
        assert_eq!(v.new_output, b"leader-done\n");
        let v = f.table.wait("j1", Duration::from_secs(20), &never()).await.expect("wait");
        assert_eq!(v.info.state, JobState::Ended(Ended::Exit(7)));
        let JobEvent::Settled { info, detail, .. } = f.event().await else { panic!("Settled") };
        assert_eq!(info.state, JobState::Ended(Ended::Exit(7)));
        assert_eq!(detail, "");
        // A job that leaves nothing behind has no separate leader status.
        f.start("exit 2").await;
        f.table.wait("j2", Duration::from_secs(20), &never()).await.expect("wait");
        assert_eq!(f.table.leader_status("j2"), None);
        assert_eq!(f.table.leader_status("j9"), None);
    }

    #[tokio::test]
    async fn kill_and_drop_reach_a_group_whose_leader_has_ended() {
        let mut f = fx();
        let pidfile = f.root.join("child.pid");
        f.start(&format!("echo tests-failed; sleep 300 & echo $! > {}; exit 7", pidfile.display())).await;
        let _ = f.event().await;
        let child = child_pid(&pidfile).await;
        assert_eq!(leader_exit(&f, "j1").await, Ended::Exit(7));
        let v = f.table.peek("j1").await.expect("peek");
        assert_eq!(v.info.state, JobState::Running);
        let v = f.table.kill("j1", Duration::from_secs(2)).await.expect("kill");
        // The command's own status stays the job's: only what it left running was stopped.
        assert_eq!(v.info.state, JobState::Ended(Ended::Exit(7)));
        assert!(gone(child).await, "the child outlived job_kill");
        let JobEvent::Settled { info, detail, .. } = f.event().await else { panic!("Settled") };
        assert_eq!(info.state, JobState::Ended(Ended::Exit(7)));
        assert_eq!(
            detail,
            "the command itself had already exited (exit 7); the processes it left running were stopped"
        );

        let f = fx();
        let pidfile = f.root.join("child2.pid");
        f.start(&format!("sleep 300 & echo $! > {}", pidfile.display())).await;
        let child = child_pid(&pidfile).await;
        assert_eq!(leader_exit(&f, "j1").await, Ended::Exit(0));
        let Fx { table, .. } = f;
        drop(table);
        assert!(gone(child).await, "the child outlived the table");
    }

    #[tokio::test]
    async fn kill_all_stops_every_running_job() {
        let mut f = fx();
        let mut pids = Vec::new();
        for _ in 0..3 {
            pids.push(f.start("sleep 300").await.pid);
        }
        f.start("exit 0").await;
        f.table.wait("j4", Duration::from_secs(20), &never()).await.expect("wait");
        f.table.kill_all(Duration::from_secs(2)).await;
        let list = f.table.list().await;
        let states: Vec<String> = list.iter().map(|i| i.state.outcome()).collect();
        assert_eq!(states, ["killed", "killed", "killed", "exit 0"]);
        assert!(pids.iter().all(|p| !alive(*p)));
        let mut settled = 0;
        let mut registered = 0;
        while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(300), f.rx.recv()).await {
            match e {
                JobEvent::Registered(_) => registered += 1,
                JobEvent::Settled { .. } => settled += 1,
                JobEvent::Matched(_) => panic!("no job of this test is watched"),
            }
        }
        assert_eq!((registered, settled), (4, 4));
    }

    #[tokio::test]
    async fn kill_all_because_says_why_in_the_detail_of_each_job_it_stops() {
        let mut f = fx();
        f.start("sleep 300").await;
        let pidfile = f.root.join("child.pid");
        f.start(&format!("sleep 300 & echo $! > {}; exit 7", pidfile.display())).await;
        child_pid(&pidfile).await;
        assert_eq!(leader_exit(&f, "j2").await, Ended::Exit(7));
        f.start("exit 0").await;
        f.table.wait("j3", Duration::from_secs(20), &never()).await.expect("wait");
        let why = "stopped by the harness when it was shut down";
        f.table.kill_all_because(Duration::from_secs(2), why).await;
        let mut details = std::collections::BTreeMap::new();
        while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(300), f.rx.recv()).await {
            if let JobEvent::Settled { info, detail, .. } = e {
                details.insert(info.id, detail);
            }
        }
        let want = [
            ("j1", why.to_string()),
            ("j2", format!("the command itself had already exited (exit 7); the processes it left running were {why}")),
            // It had ended by itself: the stop did not reach it.
            ("j3", String::new()),
        ];
        let want: std::collections::BTreeMap<String, String> =
            want.into_iter().map(|(id, d)| (id.to_string(), d)).collect();
        assert_eq!(details, want);
        assert_eq!(f.table.detail("j1").as_deref(), Some(why));
    }

    #[tokio::test]
    async fn output_past_the_limit_kills_the_job() {
        let mut f = fx_with(2_000);
        let info = f.start("yes").await;
        let _ = f.event().await;
        let JobEvent::Settled { info: settled, output, detail } = f.event().await else { panic!("Settled") };
        assert_eq!(settled.state, JobState::Killed);
        assert!(detail.contains("limit of 2000 bytes"), "{detail}");
        assert!(output.is_some());
        assert!(!alive(info.pid));
        let v = f.table.peek("j1").await.expect("peek");
        assert_eq!(v.info.state, JobState::Killed);
        assert!(v.info.output_bytes > 2_000);
    }

    #[tokio::test]
    async fn a_term_ignoring_writer_is_stopped_at_once_and_only_the_limit_is_stored() {
        let mut f = fx_with(2_000);
        let info = f.start("trap '' TERM; yes").await;
        let _ = f.event().await;
        let registered = std::time::Instant::now();
        let JobEvent::Settled { info: settled, output, detail } = f.event().await else { panic!("Settled") };
        // `yes` passes the limit at once; a TERM with any grace (it used to be 2 s) would be waited out in
        // full by a writer that ignores it. The group was killed outright.
        assert!(registered.elapsed() < Duration::from_millis(1500), "{:?}", registered.elapsed());
        assert_eq!(settled.state, JobState::Killed);
        assert!(gone(i32::try_from(info.pid).expect("pid")).await);
        // `yes` prints two bytes per line, so exactly the first 2000 bytes were stored.
        assert_eq!(f.stored(&output.expect("stored")).len(), 2_000);
        assert!(detail.contains("only the first 2000 bytes"), "{detail}");
        let v = f.table.peek("j1").await.expect("peek");
        assert!(v.new_output.len() <= 2_000);
        assert!(v.info.output_bytes >= 2_000);
    }

    #[tokio::test]
    async fn a_killed_job_cannot_write_past_the_limit_through_the_grace_period() {
        let mut f = fx_with(2_000);
        // Quiet until it has been told to stop, which it ignores; then it writes without end.
        let info = f.start("trap '' TERM; echo ready; sleep 1; yes").await;
        let _ = f.event().await;
        for _ in 0..400 {
            if f.table.list().await[0].output_bytes > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let t = std::time::Instant::now();
        let v = f.table.kill("j1", Duration::from_secs(60)).await.expect("kill");
        assert!(t.elapsed() < Duration::from_secs(20), "the grace period was waited out: {:?}", t.elapsed());
        assert_eq!(v.info.state, JobState::Killed);
        assert!(gone(i32::try_from(info.pid).expect("pid")).await);
        let JobEvent::Settled { output, detail, .. } = f.event().await else { panic!("Settled") };
        assert_eq!(f.stored(&output.expect("stored")).len(), 2_000);
        assert!(detail.contains("only the first 2000 bytes"), "{detail}");
    }

    #[tokio::test]
    async fn a_job_that_ends_by_itself_over_the_limit_keeps_the_first_bytes_and_says_so() {
        let mut f = fx_with(2_000);
        let (id, out_path, exit_path) = f.table.allocate().await.expect("allocate");
        let env =
            [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let spec =
            Spawn { script: "printf '%05000d' 0; exit 3".to_string(), cwd: f.root.clone(), env, out_path, exit_path };
        let mut running = spawn(&f.sb, &spec).expect("spawn");
        // Over, with more output than the limit, before any watcher could have stopped it.
        assert_eq!(
            running.wait(&never(), Some(Duration::from_secs(20)), u64::MAX).await,
            WaitEnd::Ended(Ended::Exit(3))
        );
        f.table.register(&id, &CallId::from("call-1"), "printf", running).await;
        let _ = f.event().await;
        let JobEvent::Settled { info, output, detail } = f.event().await else { panic!("Settled") };
        assert_eq!(info.state, JobState::Ended(Ended::Exit(3)));
        assert_eq!(info.output_bytes, 5_000);
        assert_eq!(f.stored(&output.expect("stored")).len(), 2_000);
        assert_eq!(
            detail,
            "the output was 5000 bytes; only the first 2000 bytes were stored and the rest was discarded"
        );
    }

    #[tokio::test]
    async fn unknown_ids_get_a_sentence_that_names_the_known_ones() {
        let f = fx();
        let e = f.table.peek("j9").await.expect_err("unknown");
        assert!(e.contains("no job `j9`") && e.contains("background"), "{e}");
        f.start("exit 0").await;
        f.start("exit 0").await;
        for e in [
            f.table.peek("j9").await.expect_err("unknown"),
            f.table.wait("j9", Duration::from_millis(1), &never()).await.expect_err("unknown"),
            f.table.kill("j9", Duration::from_millis(1)).await.expect_err("unknown"),
        ] {
            assert!(e.contains("`j9`") && e.contains("j1, j2"), "{e}");
        }
    }

    #[tokio::test]
    async fn ids_are_sequential_and_never_reused() {
        let f = fx();
        let (a, out, status) = f.table.allocate().await.expect("allocate");
        assert_eq!(a, "j1");
        assert!(out.ends_with("jobs/j1.out") && status.ends_with("jobs/j1.status"));
        assert_eq!(f.table.allocate().await.expect("allocate").0, "j2");
        f.table.resume_from(41).await;
        assert_eq!(f.table.allocate().await.expect("allocate").0, "j42");
        f.table.resume_from(3).await;
        assert_eq!(f.table.allocate().await.expect("allocate").0, "j43");
    }

    #[tokio::test]
    async fn the_jobs_directory_and_the_files_of_a_job_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let f = fx();
        let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        // A directory left looser by an earlier version is tightened when the next id is handed out.
        let dir = f.root.join("home/jobs");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let info = f.start("sleep 300").await;
        assert_eq!(mode(&dir), 0o700);
        // The pid record is removed when the job settles, so the files are checked while it runs.
        for p in [info.out_path.clone(), info.exit_path.clone(), proc::pid_path(&info.out_path)] {
            assert_eq!(mode(&p), 0o600, "{}", p.display());
        }
        f.table.kill(&info.id, Duration::from_secs(2)).await.expect("kill");
    }

    /// A command spawned with its record in the jobs directory, never registered.
    fn orphan_running(f: &Fx, id: &str, script: &str) -> Running {
        let dir = f.root.join("home/jobs");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let env =
            [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let spec = Spawn {
            script: script.to_string(),
            cwd: f.root.clone(),
            env,
            out_path: dir.join(format!("{id}.out")),
            exit_path: dir.join(format!("{id}.status")),
        };
        spawn(&f.sb, &spec).expect("spawn")
    }

    /// Makes the record of `id` a previous daemon's: it names another process as its owner.
    fn as_previous_daemons(f: &Fx, id: &str) {
        let path = f.root.join(format!("home/jobs/{id}.pid"));
        let text = std::fs::read_to_string(&path).expect("record");
        assert!(text.contains("\nowner "), "{text}");
        let kept: String = text.lines().filter(|l| !l.starts_with("owner ")).map(|l| format!("{l}\n")).collect();
        std::fs::write(&path, format!("{kept}owner 1 1.000000\n")).expect("write");
    }

    /// A command of a "previous daemon".
    fn orphan(f: &Fx, id: &str) -> u32 {
        let mut running = orphan_running(f, id, "sleep 300");
        running.disarm();
        as_previous_daemons(f, id);
        running.pid
    }

    fn table_over(f: &Fx) -> (JobTable, UnboundedReceiver<JobEvent>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (JobTable::new(f.root.join("home/jobs"), f.blobs.clone(), tx, 1 << 20), rx)
    }

    fn no_files_left(f: &Fx, id: &str) {
        for ext in ["pid", "out", "status"] {
            assert!(!f.root.join(format!("home/jobs/{id}.{ext}")).exists(), "{id}.{ext} was not removed");
        }
    }

    fn leftover(f: &Fx, id: &str, pid: u32, killed: bool, left_running: bool, exit_code: Option<i32>) -> Leftover {
        let out_path = f.root.join(format!("home/jobs/{id}.out"));
        Leftover { id: id.to_string(), pid, killed, left_running, exit_code, out_path }
    }

    #[tokio::test]
    async fn a_new_table_kills_the_previous_daemons_confirmed_group_and_clears_its_files() {
        let f = fx();
        let pid = orphan(&f, "j7");
        assert!(alive(pid));
        let (table, _rx) = table_over(&f);
        assert_eq!(table.leftovers(), [leftover(&f, "j7", pid, true, false, None)]);
        assert!(gone(i32::try_from(pid).expect("pid")).await, "the orphaned group was not killed");
        no_files_left(&f, "j7");
        // Its id is not handed out again.
        assert_eq!(table.allocate().await.expect("allocate").0, "j8");
        // The sweep can be run for a directory without a table; a group that is gone is only cleared.
        let pid = orphan(&f, "j9");
        let group = -i32::try_from(pid).expect("pid");
        // SAFETY: stopping the test's own sleeping process.
        unsafe {
            libc::kill(group, libc::SIGKILL);
        }
        for _ in 0..400 {
            // SAFETY: signal 0 only tests for existence. Nothing is left of the group, zombies included, at ESRCH.
            if unsafe { libc::kill(group, 0) } != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(clear_leftovers(&f.root.join("home/jobs")), [leftover(&f, "j9", pid, false, false, None)]);
        no_files_left(&f, "j9");
        assert!(clear_leftovers(&f.root.join("home/jobs")).is_empty());
    }

    #[tokio::test]
    async fn a_previous_daemons_job_that_ended_by_itself_keeps_its_status_and_output_until_taken() {
        let f = fx();
        let dir = f.root.join("home/jobs");
        // It ran on, unwatched, after its daemon went down, and exited 3.
        let mut running = orphan_running(&f, "j4", "echo built; echo failed; exit 3");
        assert_eq!(
            running.wait(&never(), Some(Duration::from_secs(20)), u64::MAX).await,
            WaitEnd::Ended(Ended::Exit(3))
        );
        assert!(!running.group_alive());
        running.disarm();
        as_previous_daemons(&f, "j4");
        let pid = running.pid;
        drop(running);
        let (table, _rx) = table_over(&f);
        assert_eq!(table.leftovers(), [leftover(&f, "j4", pid, false, false, Some(3))]);
        assert!(table.leftovers().iter().all(Leftover::ended_by_itself));
        // The record is gone; the output and status are kept for the session.
        assert!(!dir.join("j4.pid").exists());
        assert!(dir.join("j4.out").exists() && dir.join("j4.status").exists());
        let end = table.ended_while_down("j4").expect("it ended by itself");
        assert_eq!((end.exit_code, end.detail.as_str()), (3, ""));
        assert_eq!(f.stored(&end.output.expect("stored")), "built\nfailed\n");
        // A later table (one whose session did not take it) finds no leftover, but still how it ended,
        // with its output stored under that table's limit.
        let (tx, _rx8) = tokio::sync::mpsc::unbounded_channel();
        let later = JobTable::new(dir.clone(), f.blobs.clone(), tx, 8);
        assert!(later.leftovers().is_empty());
        let end = later.ended_while_down("j4").expect("it ended by itself");
        assert_eq!(f.stored(&end.output.expect("stored")), "built\nfa");
        assert_eq!(
            end.detail,
            "the output was 13 bytes; only the first 8 bytes were stored and the rest was discarded"
        );
        // Taken: its files go, and its id is still not handed out again.
        later.discard("j4");
        no_files_left(&f, "j4");
        assert!(later.ended_while_down("j4").is_none());
        assert_eq!(later.allocate().await.expect("allocate").0, "j5");
        // The files of a command that still has a pid record (this process's), of a job a table runs, and
        // of an id that is not one, are neither read nor removed.
        let mut mine = orphan_running(&f, "j7", "exit 0");
        assert_eq!(mine.wait(&never(), Some(Duration::from_secs(20)), u64::MAX).await, WaitEnd::Ended(Ended::Exit(0)));
        assert!(later.ended_while_down("j7").is_none());
        later.discard("j7");
        assert!(dir.join("j7.pid").exists() && dir.join("j7.status").exists());
        f.start("exit 0").await;
        f.table.wait("j1", Duration::from_secs(20), &never()).await.expect("wait");
        assert!(f.table.ended_while_down("j1").is_none());
        f.table.discard("j1");
        assert!(dir.join("j1.out").exists() && dir.join("j1.status").exists());
        assert!(later.ended_while_down("../j4").is_none());
    }

    #[tokio::test]
    async fn a_new_table_kills_a_group_that_outlived_its_leader_and_reports_one_it_cannot_confirm() {
        let f = fx();
        let dir = f.root.join("home/jobs");
        let (mut leaders, mut children) = (Vec::new(), Vec::new());
        for id in ["j5", "j6"] {
            let pidfile = f.root.join(format!("{id}.child"));
            let mut running = orphan_running(&f, id, &format!("sleep 300 & echo $! > {}", pidfile.display()));
            // The previous daemon saw the leader exit and recorded who was left in its group.
            assert_eq!(
                running.wait(&never(), Some(Duration::from_secs(20)), u64::MAX).await,
                WaitEnd::Ended(Ended::Exit(0))
            );
            assert_eq!(
                running.wait_group(&never(), Some(Duration::from_millis(50)), u64::MAX).await,
                WaitEnd::Deadline
            );
            running.disarm();
            as_previous_daemons(&f, id);
            leaders.push(running.pid);
            children.push(child_pid(&pidfile).await);
        }
        // j6's record names nobody who is still there: only its leader, long gone.
        let record = std::fs::read_to_string(dir.join("j6.pid")).expect("record");
        assert!(record.contains("\nmember "), "{record}");
        std::fs::write(dir.join("j6.pid"), record.lines().next().expect("leader line")).expect("write");

        let (table, _rx) = table_over(&f);
        let want = [
            leftover(&f, "j5", leaders[0], true, false, Some(0)),
            leftover(&f, "j6", leaders[1], false, true, Some(0)),
        ];
        assert_eq!(table.leftovers(), want);
        assert!(gone(children[0]).await, "the group that outlived its leader was not killed");
        assert!(alive(u32::try_from(children[1]).expect("pid")));
        no_files_left(&f, "j5");
        no_files_left(&f, "j6");
        // SAFETY: stopping the test's own sleeping process.
        unsafe {
            libc::kill(children[1], libc::SIGKILL);
        }
    }

    #[tokio::test]
    async fn a_record_whose_start_time_does_not_match_is_not_signalled() {
        let f = fx();
        let pid = orphan(&f, "j3");
        // The pid now "belongs" to a different process: the recorded start time is wrong.
        std::fs::write(f.root.join("home/jobs/j3.pid"), format!("{pid} 1.000000\n")).expect("write");
        let (table, _rx) = table_over(&f);
        // It is reported as still there, so that the caller can say that something may be running.
        assert_eq!(table.leftovers(), [leftover(&f, "j3", pid, false, true, None)]);
        assert!(alive(pid));
        no_files_left(&f, "j3");
        // A record without a start time is not enough to signal either.
        let pid2 = orphan(&f, "j4");
        std::fs::write(f.root.join("home/jobs/j4.pid"), format!("{pid2} -\n")).expect("write");
        let (table2, _rx2) = table_over(&f);
        assert_eq!(table2.leftovers(), [leftover(&f, "j4", pid2, false, true, None)]);
        assert!(alive(pid2));
        // SAFETY: cleaning up the test's own sleeping processes.
        unsafe {
            libc::kill(-i32::try_from(pid).expect("pid"), libc::SIGKILL);
            libc::kill(-i32::try_from(pid2).expect("pid"), libc::SIGKILL);
        }
    }

    #[tokio::test]
    async fn a_new_table_leaves_the_commands_of_this_process_alone() {
        let f = fx();
        // A command of a table of this process that is still winding down: its record names us.
        let running = orphan_running(&f, "j2", "sleep 300");
        let (table, _rx) = table_over(&f);
        assert!(table.leftovers().is_empty(), "{:?}", table.leftovers());
        assert!(alive(running.pid));
        for ext in ["pid", "out", "status"] {
            assert!(f.root.join(format!("home/jobs/j2.{ext}")).exists(), "j2.{ext} was removed");
        }
        // Its id is not handed out again.
        assert_eq!(table.allocate().await.expect("allocate").0, "j3");
        let pid = running.pid;
        drop(running);
        assert!(gone(i32::try_from(pid).expect("pid")).await);
    }

    #[tokio::test]
    async fn list_is_in_id_order_with_state_and_size() {
        let f = fx();
        assert!(f.table.list().await.is_empty());
        f.start("echo abc").await;
        f.start("sleep 300").await;
        f.table.wait("j1", Duration::from_secs(20), &never()).await.expect("wait");
        let list = f.table.list().await;
        let ids: Vec<&str> = list.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["j1", "j2"]);
        assert_eq!(list[0].state, JobState::Ended(Ended::Exit(0)));
        assert_eq!(list[0].output_bytes, 4);
        assert_eq!(list[1].state, JobState::Running);
        assert_eq!(list[1].command, "sleep 300");
        f.table.kill_all(Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn dropping_the_table_kills_running_jobs() {
        let f = fx();
        let pid = f.start("sleep 300").await.pid;
        assert!(alive(pid));
        let Fx { table, .. } = f;
        drop(table);
        for _ in 0..200 {
            if !alive(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the job outlived its table");
    }

    #[tokio::test]
    async fn job_exceeding_memory_limit_is_terminated_and_settled_with_guard_fact() {
        let mut f = fx();
        let limit = 8 * 1024 * 1024;
        f.table.set_max_memory_bytes(Some(limit));
        let info =
            f.start("x=0123456789abcdef0123456789abcdef; for ((i=0; i<20; i++)); do x=\"$x$x\"; done; sleep 30").await;
        let view = f.table.wait(&info.id, Duration::from_secs(15), &never()).await.expect("wait");
        assert_eq!(view.info.state, JobState::Killed);
        let detail = f.table.detail(&info.id).expect("detail");
        assert!(detail.starts_with("killed: memory limit ("), "{detail}");
        assert!(detail.contains("exceeded 8 MiB — harness guard, not target OOM evidence)"), "{detail}");
        let mut settled = None;
        while let Ok(ev) = f.rx.try_recv() {
            if let JobEvent::Settled { info: s_info, detail: s_detail, .. } = ev {
                settled = Some((s_info, s_detail));
            }
        }
        let (s_info, s_detail) = settled.expect("settled event");
        assert_eq!(s_info.state, JobState::Killed);
        assert_eq!(s_detail, detail);
    }
}
