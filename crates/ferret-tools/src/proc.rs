//! Running a command so that its output and exit status survive whatever happens to this process.
//!
//! CONTRACT.
//!
//! A command writes its output to a file and its exit status to another, both opened by us and
//! inherited as file descriptors (so they can live where the sandbox forbids the command to open
//! files). The files outlive this process; a command is not carried over: a restarted daemon does not
//! adopt it but kills what its pid record lets it confirm (`jobs::clear_leftovers`).
//!
//! ## `spawn`
//! Runs, via `Sandbox::command`, this wrapper script with `spec.script` as `$0`:
//!
//! ```text
//! /bin/bash -c "$0" 2>&1; echo $? >&2
//! ```
//!
//! with stdin `/dev/null`, stdout = `out_path` and stderr = `exit_path` (both created fresh: a
//! leftover file of that name is removed first, never appended to), working directory `spec.cwd`,
//! environment exactly `spec.env` (cleared first), and its
//! own process group (`process_group(0)`). A sandboxed command (`Sandbox::nproc_limit`, set by
//! `sandbox.nproc_headroom`; not a `spawn_launched` one) also has its RLIMIT_NPROC, soft and hard, lowered to that limit
//! before it starts (`procinfo::set_nproc` in a `pre_exec` hook), so that nothing it starts can fill the user's process
//! table: the daemon, whose own limit is higher, can still fork the processes that stop it. When the user already
//! holds as many processes as that limit, `spawn` is an error that says what to do and starts nothing. So `out_path` holds stdout and stderr of the command in
//! the order they were written, and `exit_path` ends up holding the status as a decimal number.
//! Anything else in `exit_path` (the sandbox launcher or the shell complaining) means the command did
//! not start properly: [`Ended::Failed`] carries that text.
//!
//! ## `poll`
//! Non-blocking. If we are the parent, reap the child when it has exited (`try_wait`). The command
//! has ended only when the leader has exited and its process group has no live members. The
//! leader's status is retained while descendants finish, including descendants that keep writing
//! after the shell exits. Zombie-only groups are complete: their file descriptors are closed.
//! The status comes from `exit_path`: a number `0..=255` → `Exit(n)` (a code above 128 is
//! only conventionally a signal; see [`Ended::fact`]); empty → `Signal(sig)` if the reaped leader
//! itself reports a signal, else `Unknown`; other text → `Failed(text)`. Until then `None`. Once it
//! has returned `Some`, it keeps returning the same value.
//!
//! ## `wait`
//! Polls every 50 ms (`POLL`, 25 ms for the first second, 200 ms after 10 s) until the command ends, `cancel`
//! fires, `deadline` elapses, the output file is larger than `max_bytes`, or — when `max_memory_bytes` is set
//! (`Running::with_max_memory_bytes` / `Running::set_max_memory_bytes` / `Running::wait_bounded`, or
//! `FERRET_MAX_MEMORY_BYTES` > 0) — the process group's resident physical footprint
//! (`group_memory_bytes`: macOS `proc_pid_rusage(..., RUSAGE_INFO_V2).ri_phys_footprint` summed over
//! `procinfo::group(pgid)`, Linux `/proc/<pid>/smaps_rollup` `Pss:` falling back to `/proc/<pid>/statm` RSS;
//! read from the kernel's tables, no process started) exceeds `max_memory_bytes` — whichever happens first — and
//! says which. It never kills anything: the caller stops the group with `terminate`, whose signals reach only a
//! group confirmed to be the command's (*Process groups*). The memory limit is the group's: a process that left
//! the group (`setsid`) is outside it, as it is outside `terminate`; RLIMIT_NPROC still bounds it, and the census
//! (`sandbox::census`, by sandbox identity) still finds and stops it.
//!
//! ## Process groups
//! Who is in a group, and in what state, is read from the kernel's tables (`procinfo`: libproc on macOS, `/proc` on
//! Linux). No process is started to look: `/bin/ps` is never run, so a full process table does not blind the harness
//! and polling costs no fork. A group state the kernel would not give is `Unknown`. A command that has run for 10 s
//! is looked at every 200 ms instead of every 50.
//!
//! A command is not over while its group has live members. `poll` and `wait` report the leader;
//! `group_alive` and `wait_group` look at the whole group. Once the leader has ended and the group has
//! been seen empty the command is over for good: its group id may be reused, so it is never probed or
//! signalled again. A `Running` that is dropped while armed (not over, and not `disarm`ed, as
//! `JobTable::register` does) SIGKILLs its group.
//!
//! ## Pid record
//! `spawn` writes `<job>.pid` beside the output file, `<pid> <start time>` of the leader, for crash
//! recovery, and an `owner <pid> <start time>` line naming this process; a command whose record
//! cannot be written is stopped and the spawn fails. While `wait_group` sees the group outlive its
//! leader it adds a `member <pid> <start time>` line for each process then in the group, and
//! replaces them when none of those is left. `kill_recorded_group` signals a recorded group only when
//! its leader, or a recorded member that is still in the group, is alive with the recorded start
//! time.
//!
//! ## `terminate`
//! Sends TERM to the process group; polls for up to `grace`; if anything in the group is still alive,
//! sends KILL to the group and waits for live members to disappear. Returns what `poll`
//! then reports. Safe to call after the leader exits while descendants remain: a group that outlived
//! its leader is stopped all the same. A persisted owner marker (an inert argument of the wrapper,
//! kept beside the status file) refuses a replacement leader when adopting an old pid; an
//! group whose state is `Unknown` (the kernel's tables could not be read) is still signalled, unless its recorded
//! leader is known to have been replaced (its start time was read at spawn and the pid now has another); a group
//! that is signalled and then cannot be confirmed gone, and a group that was replaced, is reported as
//! [`Ended::TrackingFailed`] and keeps its pid record (`jobs` leaves it for the next start to clear).
//! On a command that has already ended it does nothing.
//! `terminate_within(grace, max_bytes)` also ends the grace period as soon as the output file passes
//! `max_bytes`, so that a command which ignores TERM cannot write through it.
//! `reap_strays()` stops what is left in the group of a command whose leader has exited (a foreground `bash`
//! command's detached children) with `kill`: the same identity-checked signals, so a group that was replaced is
//! not signalled. It returns how many live members it saw (`0` for an empty group).
//!
//! `ExternalGroup` checkpoints externally spawned PTY groups into the same private pid record
//! format. Refresh requires a previously confirmed leader/member identity; restart cleanup reuses
//! `kill_recorded_group`, leaving uncertain or reused groups untouched. PTY output is not a job.
//!
//! ## `spawn_launched`
//! For a command that ferret starts itself, outside the sandbox, with an argv it built (`box_exec` runs
//! `docker exec ...`). Same files, process group, pid record and owner marker as `spawn`, but the program
//! is `/bin/bash -c '"$@" 2>&1; echo $? >&2' <owner> <launcher.program> <launcher.args...>`: the arguments
//! are an argv that no shell reads, `spec.script` is not run, and the environment is `spec.env` only.
//! The caller confines whatever the launcher runs. A `launcher.remote_stop` is called with the signal
//! each time the group is signalled (`terminate`, `kill`) and with KILL when an armed `Running` is dropped,
//! because the command runs where this process cannot signal it. With one, `terminate`'s TERM is not sent
//! to the local client (it ends with the command, so its status is the command's); KILL is sent to both.
//!
//! ## Output
//! `output_len` is the current size of the output file; `read_output(from)` returns its bytes from
//! offset `from` to the end (empty when `from` is at or past the end).
//!
//! Tests required (real processes, `Sandbox` in mode `none`, everything under a `tempfile` dir):
//! exit 0 and non-zero; stdout/stderr interleaved in order; a command killed by a signal; a command
//! that does not exist (exit 127); `wait` ending by deadline, by cancel and by size; `terminate`
//! kills a whole tree (`sleep 300 & sleep 300 & wait`) and a process that ignores TERM; a group the kernel's table
//! would not list is still stopped, and an adopted one is refused only when its leader was replaced
//! (`a_group_that_cannot_be_inspected_is_still_stopped`,
//! `an_unreadable_table_signals_an_adopted_group_unless_its_leader_was_replaced`); in a process that cannot fork at all
//! a command started earlier is still found and stopped (`a_full_process_table_does_not_stop_a_command_from_being_stopped`);
//! a command that forks until it cannot stops at its limit (`a_command_cannot_fill_the_process_table`); environment
//! is exactly what was given; cwd; output readable incrementally while running; `adopt` of a running
//! command sees it end and reads its status; scripts with quotes, newlines and `$` reach bash intact.

use crate::procinfo;
use crate::sandbox::Sandbox;
use std::collections::BTreeMap;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

/// Runs the script in `$0` and then appends its exit status, as a number, to stderr (the exit file).
const WRAPPER: &str = "/bin/bash -c \"$0\" 2>&1; echo $? >&2";

fn seatbelt_wrapper(sandbox: &crate::sandbox::Sandbox, script: &str) -> String {
    if sandbox.mode() == ferret_core::config::SandboxMode::Seatbelt && script.contains("<<") {
        if let Some(modern) = crate::sandbox::Sandbox::modern_bash() {
            return format!("{modern} -c \"$0\" 2>&1; echo $? >&2");
        }
    }
    WRAPPER.to_string()
}

/// Runs the launcher's program and arguments (`$@`, an inert owner marker is `$0`) and then appends the
/// exit status, as `WRAPPER` does. The arguments are never parsed by this shell.
const LAUNCH_WRAPPER: &str = "\"$@\" 2>&1; echo $? >&2";

/// A command that has run this long is looked at less often (every 200 ms instead of every 50).
const LONG_WAIT: Duration = Duration::from_secs(10);

/// How long `terminate` waits for the leader and group to disappear after KILL.
const KILL_SETTLE: Duration = Duration::from_secs(5);

const REPLACED: &str = "the recorded process-group id now belongs to a different leader; it was not signalled";
const UNINSPECTABLE: &str =
    "the process group could not be inspected safely; it may still be running and was not signalled";

/// What stops a command that runs somewhere this process cannot signal (a process in a container):
/// called with a signal number (`SIGTERM`, then `SIGKILL`) whenever the command's group is signalled.
/// It must return quickly and may be called more than once.
#[derive(Clone)]
pub struct RemoteStop(pub Arc<dyn Fn(i32) + Send + Sync>);

std::thread_local! {
    static AWAIT_REMOTE_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// True inside [`Running::kill`] while invoking [`RemoteStop`] on a blocking worker, so callers like
/// `boxctl` can wait for `docker exec kill -KILL` to finish without ever blocking `Drop` or an async worker.
pub(crate) fn awaiting_remote_stop() -> bool {
    AWAIT_REMOTE_STOP.with(std::cell::Cell::get)
}

fn call_remote_stop_awaiting(remote: &RemoteStop, signal: i32) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            AWAIT_REMOTE_STOP.with(|c| c.set(false));
        }
    }
    AWAIT_REMOTE_STOP.with(|c| c.set(true));
    let _reset = Reset;
    (remote.0)(signal);
}

impl std::fmt::Debug for RemoteStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemoteStop")
    }
}

/// A program that ferret itself built, run in place of `Sandbox::command` (see [`spawn_launched`]). The
/// arguments are an argv: they are handed to the program as they are.
#[derive(Clone, Debug)]
pub struct Launcher {
    pub program: String,
    pub args: Vec<String>,
    pub remote_stop: Option<RemoteStop>,
}

#[derive(Clone, Debug)]
pub struct Spawn {
    pub script: String,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub out_path: PathBuf,
    pub exit_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ended {
    Exit(i32),
    Signal(i32),
    /// The process is gone and left no status.
    Unknown,
    /// The command could not be started; the text says why.
    Failed(String),
    /// Ownership or process inspection failed after the command started; its effects may continue.
    TrackingFailed(String),
}

fn signal_name(sig: i32) -> Option<&'static str> {
    Some(match sig {
        libc::SIGHUP => "HUP",
        libc::SIGINT => "INT",
        libc::SIGQUIT => "QUIT",
        libc::SIGILL => "ILL",
        libc::SIGTRAP => "TRAP",
        libc::SIGABRT => "ABRT",
        libc::SIGBUS => "BUS",
        libc::SIGFPE => "FPE",
        libc::SIGKILL => "KILL",
        libc::SIGUSR1 => "USR1",
        libc::SIGSEGV => "SEGV",
        libc::SIGUSR2 => "USR2",
        libc::SIGPIPE => "PIPE",
        libc::SIGALRM => "ALRM",
        libc::SIGTERM => "TERM",
        _ => return None,
    })
}

/// The highest signal number of this platform; a larger `code - 128` is not a signal.
const MAX_SIGNAL: i32 = if cfg!(target_os = "linux") { 64 } else { 31 };

impl Ended {
    /// A line explaining an exit code above 128, which conventionally means death by signal `code - 128`.
    /// The signal is named only when `code - 128` is a signal number at all.
    pub fn fact(&self) -> Option<String> {
        match self {
            Ended::Exit(n) if *n > 128 => {
                let sig = n - 128;
                let convention =
                    format!("exit code {n}: 128+N conventionally means the command was killed by signal N");
                Some(if sig <= MAX_SIGNAL {
                    let name = signal_name(sig).map(|s| format!(" ({s})")).unwrap_or_default();
                    format!("{convention}, here signal {sig}{name}")
                } else {
                    format!("{convention}, but {sig} is not a signal number, so this is the command's own exit code")
                })
            }
            _ => None,
        }
    }

    /// An exit, signal, missing status, start failure, or explicit process-tracking failure.
    pub fn outcome(&self) -> String {
        match self {
            Ended::Exit(n) => format!("exit {n}"),
            Ended::Signal(s) => match signal_name(*s) {
                Some(name) => format!("killed by signal {s} ({name})"),
                None => format!("killed by signal {s}"),
            },
            Ended::Unknown => "ended without a status".to_string(),
            Ended::Failed(_) => "could not start".to_string(),
            Ended::TrackingFailed(_) => "process tracking failed".to_string(),
        }
    }
}

/// Poll cadence of [`Running::wait`]: the first second, then until `LONG_WAIT`, then after it.
const FAST_POLL: Duration = Duration::from_millis(25);
const POLL: Duration = Duration::from_millis(50);
const SLOW_POLL: Duration = Duration::from_millis(200);

/// Default optional process-group memory ceiling from `FERRET_MAX_MEMORY_BYTES` (> 0 bytes), else `None`.
pub fn default_max_memory_bytes() -> Option<u64> {
    std::env::var("FERRET_MAX_MEMORY_BYTES").ok().and_then(|s| s.trim().parse::<u64>().ok()).filter(|n| *n > 0)
}

/// Header fact emitted when the harness stops a process group for exceeding `limit_bytes`.
pub fn memory_limit_fact(measured_bytes: u64, limit_bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    let measured = measured_bytes.div_ceil(MIB);
    let limit = limit_bytes / MIB;
    format!("killed: memory limit ({measured} MiB exceeded {limit} MiB — harness guard, not target OOM evidence)")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitEnd {
    Ended(Ended),
    Deadline,
    Cancelled,
    TooMuchOutput,
    TooMuchMemory { measured_bytes: u64, limit_bytes: u64 },
}

#[derive(Debug)]
pub struct Running {
    pub pid: u32,
    pub out_path: PathBuf,
    pub exit_path: PathBuf,
    pub started_ms: u64,
    child: Option<tokio::process::Child>,
    ended: Option<Ended>,
    /// While set, dropping this value kills the command's process group.
    armed: bool,
    /// Set once the leader has ended and the group has been seen empty; the group id is not ours after that.
    over: bool,
    /// The leader's start time, as written to the pid record.
    start: Option<String>,
    /// The group members named in the pid record (none while the leader runs).
    members: Vec<(u32, String)>,
    /// The marker the wrapper was started with; read back from beside the status file when adopting.
    owner: Option<String>,
    /// Stops the command where it really runs, when that is not a process of this machine.
    remote_stop: Option<RemoteStop>,
    /// Optional process-group resident memory ceiling in bytes checked on each poll tick.
    max_memory_bytes: Option<u64>,
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.armed {
            if let Some(remote) = &self.remote_stop {
                (remote.0)(libc::SIGKILL);
            }
            let own = self.child.is_some();
            // An unreadable process table does not spare a leader that is ours.
            if matches!(group_state(self.pid, self.owner.as_deref(), own), GroupState::Live)
                || (own && group_alive(self.pid))
            {
                signal_group(self.pid, libc::SIGKILL);
            }
        }
    }
}

/// Where `spawn` records the leader's pid and start time for a command whose output goes to `out_path`.
pub fn pid_path(out_path: &Path) -> PathBuf {
    out_path.with_extension("pid")
}

/// The start time of process `pid` as the OS reports it (text, comparable only with itself), or `None`
/// when it cannot be read or the process is gone.
pub fn process_start(pid: u32) -> Option<String> {
    procinfo::start_of(pid)
}

/// What a pid record says about a command's process group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PidRecord {
    /// The leader's pid, which is also the id of the process group.
    pub pid: u32,
    /// The leader's start time (`None` when it could not be read at spawn).
    pub start: Option<String>,
    /// Processes seen in the group after its leader had exited, each with its start time.
    pub members: Vec<(u32, String)>,
    /// The process that started the command (pid and start time), when it could be read.
    pub owner: Option<(u32, String)>,
}

impl PidRecord {
    /// Whether the command was started by this very process (not by an earlier run of it).
    pub fn is_ours(&self) -> bool {
        self.owner.is_some() && self.owner == this_process()
    }
}

/// This process as a pid record names it: its pid and start time.
fn this_process() -> Option<(u32, String)> {
    static ME: std::sync::OnceLock<Option<(u32, String)>> = std::sync::OnceLock::new();
    ME.get_or_init(|| {
        let pid = std::process::id();
        process_start(pid).map(|start| (pid, start))
    })
    .clone()
}

/// What became of a recorded process group (see [`kill_recorded_group`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordedGroup {
    /// No process group with the recorded id is alive.
    Gone,
    /// A group with the recorded id is alive, but nothing confirms that it is the recorded one: not signalled.
    Unconfirmed,
    /// The group was confirmed and SIGKILLed.
    Killed,
}

/// At most this many group members are named in a pid record; one that is still there confirms the group.
const MAX_RECORDED_MEMBERS: usize = 32;

/// The record as text: `<pid> <start time or ->`, then one `member <pid> <start time>` line per member
/// and an `owner <pid> <start time>` line.
fn write_pid_record(path: &Path, record: &PidRecord) -> io::Result<()> {
    let mut text = format!("{} {}\n", record.pid, record.start.as_deref().unwrap_or("-"));
    for (pid, start) in &record.members {
        text.push_str(&format!("member {pid} {start}\n"));
    }
    if let Some((pid, start)) = &record.owner {
        text.push_str(&format!("owner {pid} {start}\n"));
    }
    use std::io::Write;
    let mut f = private_file_options();
    f.write(true).create(true).truncate(true);
    f.open(path)?.write_all(text.as_bytes())
}

/// Options for a file only the owner may read or write (mode 0600 on Unix, set at creation).
fn private_file_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// The pid record left by an earlier run, or `None` when there is none or it cannot be understood.
pub fn read_pid_record(path: &Path) -> Option<PidRecord> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let mut leader = lines.next()?.split_whitespace();
    let pid = leader.next()?.parse().ok()?;
    let start = leader.next().filter(|s| *s != "-").map(str::to_string);
    let (mut members, mut owner) = (Vec::new(), None);
    for line in lines {
        let mut parts = line.split_whitespace();
        let (Some(kind), Some(pid), Some(start)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let Ok(pid) = pid.parse() else { continue };
        match kind {
            "member" => members.push((pid, start.to_string())),
            "owner" => owner = Some((pid, start.to_string())),
            _ => {}
        }
    }
    Some(PidRecord { pid, start, members, owner })
}

/// The process group of `pid`, when that process exists.
fn pgid_of(pid: u32) -> Option<u32> {
    let p = target(pid)?;
    // SAFETY: getpgid(2) takes a plain integer and has no memory effects.
    u32::try_from(unsafe { libc::getpgid(p) }).ok()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_smaps_rollup_pss_bytes(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pss:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_statm_rss_bytes(text: &str, page_size: u64) -> Option<u64> {
    let pages = text.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(pages.saturating_mul(page_size))
}

/// Resident physical memory footprint of process `pid` in bytes, or `None` when `pid` is gone or
/// cannot be inspected.
pub fn process_memory_bytes(pid: u32) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let p = target(pid)?;
        // SAFETY: rusage_info_v2 consists of plain integer fields for which all-zero is valid.
        let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
        // SAFETY: proc_pid_rusage writes sizeof(rusage_info_v2) bytes directly into the buffer
        // addressed by its third argument when flavor == RUSAGE_INFO_V2.
        let rc =
            unsafe { libc::proc_pid_rusage(p, libc::RUSAGE_INFO_V2, (&mut info as *mut libc::rusage_info_v2).cast()) };
        (rc == 0).then_some(info.ri_phys_footprint)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = target(pid)?;
        if let Ok(rollup) = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) {
            if let Some(pss) = parse_smaps_rollup_pss_bytes(&rollup) {
                return Some(pss);
            }
        }
        let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
        // SAFETY: sysconf(_SC_PAGESIZE) takes a plain integer constant and has no memory effects.
        let page_size =
            u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok().filter(|n| *n > 0).unwrap_or(4096);
        parse_statm_rss_bytes(&statm, page_size)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// Summed resident physical footprint in bytes across all live members of process group `pgid`, as the kernel's
/// table lists them (`procinfo::group`; no process is started to look). A table that cannot be read counts as
/// nothing measured: the watchdog then stops nothing, and the process limit (RLIMIT_NPROC) still holds.
pub fn group_memory_bytes(pgid: u32) -> u64 {
    procinfo::group(pgid)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| !p.zombie)
        .filter_map(|p| process_memory_bytes(p.pid))
        .fold(0u64, u64::saturating_add)
}

/// The live processes of group `pgid` with their start times: what identifies a group whose leader is gone.
fn group_members(pgid: u32) -> Vec<(u32, String)> {
    let mut members: Vec<(u32, String)> =
        procinfo::group(pgid).unwrap_or_default().into_iter().filter(|p| !p.zombie).map(|p| (p.pid, p.start)).collect();
    members.sort();
    members.truncate(MAX_RECORDED_MEMBERS);
    members
}

/// Whether `pid` is still the process that started at `start` and is in group `pgid`.
fn is_member(pgid: u32, pid: u32, start: &str) -> bool {
    process_start(pid).as_deref() == Some(start) && pgid_of(pid) == Some(pgid)
}

/// SIGKILLs the recorded group when it is alive and confirmed to be the recorded one: its leader is
/// still the recorded process (same start time), or a recorded member is (same start time, still in
/// the group). A group whose identity cannot be confirmed is never signalled.
pub fn kill_recorded_group(record: &PidRecord) -> RecordedGroup {
    if !group_alive(record.pid) {
        return RecordedGroup::Gone;
    }
    let leader = record.start.as_deref().is_some_and(|start| process_start(record.pid).as_deref() == Some(start));
    if !leader && !record.members.iter().any(|(pid, start)| is_member(record.pid, *pid, start)) {
        return RecordedGroup::Unconfirmed;
    }
    signal_group(record.pid, libc::SIGKILL);
    RecordedGroup::Killed
}

/// An externally spawned process group (for example a PTY) using the same identity-checked crash
/// records as ordinary jobs. The owner retains/reaps its Child; this tracker never assumes a numeric
/// pid still names that child after it has observed the group disappear.
#[derive(Debug)]
pub struct ExternalGroup {
    path: PathBuf,
    record: PidRecord,
    over: bool,
}

impl ExternalGroup {
    /// Call while the freshly spawned group leader is still owned and unreaped. The path belongs
    /// in the session's protected jobs directory, using JobTable::allocate + pid_path.
    pub fn track(pid: u32, path: PathBuf) -> io::Result<Self> {
        let start = process_start(pid).ok_or_else(|| {
            io::Error::other("The PTY leader exited before its identity could be recorded; open another terminal.")
        })?;
        if pgid_of(pid) != Some(pid) {
            return Err(io::Error::other("The PTY process did not establish its own process group."));
        }
        let record = PidRecord { pid, start: Some(start), members: group_members(pid), owner: this_process() };
        write_external_record(&path, &record)?;
        Ok(Self { path, record, over: false })
    }

    pub fn record_path(&self) -> &Path {
        &self.path
    }

    /// Refresh known members only while an existing recorded identity confirms the group. Never
    /// adopt a group that merely has the old group number. Unknown identity is left for the operator.
    pub fn refresh(&mut self) -> io::Result<()> {
        if self.over {
            return Ok(());
        }
        if !group_alive(self.record.pid) {
            self.over = true;
            let _ = std::fs::remove_file(&self.path);
            return Ok(());
        }
        let leader = self.record.start.as_deref().is_some_and(|s| is_member(self.record.pid, self.record.pid, s));
        if !leader && !self.record.members.iter().any(|(pid, start)| is_member(self.record.pid, *pid, start)) {
            return Err(io::Error::other("The PTY process-group identity is no longer confirmed; its crash record was not widened to unrelated processes."));
        }
        let members = group_members(self.record.pid);
        if members != self.record.members {
            let mut record = self.record.clone();
            record.members = members;
            write_external_record(&self.path, &record)?;
            self.record = record;
        }
        Ok(())
    }

    /// Stop only an identity-confirmed group. A gone/unconfirmed group is never signalled by pid
    /// number alone. The caller must still reap its owned Child.
    pub fn stop(&mut self) -> RecordedGroup {
        if self.over {
            return RecordedGroup::Gone;
        }
        let _ = self.refresh();
        if self.over {
            return RecordedGroup::Gone;
        }
        let result = kill_recorded_group(&self.record);
        if result != RecordedGroup::Unconfirmed {
            self.over = true;
            let _ = std::fs::remove_file(&self.path);
        }
        result
    }
}

impl Drop for ExternalGroup {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Replace a PTY identity checkpoint atomically; a daemon crash cannot leave a truncated replacement
/// in place of the last sound record. The directory is protected from actor writes.
fn write_external_record(path: &Path, record: &PidRecord) -> io::Result<()> {
    let pending = path.with_extension(format!("pid-pending-{:032x}", rand::random::<u128>()));
    let result = write_pid_record(&pending, record).and_then(|()| std::fs::rename(&pending, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&pending);
    }
    result
}

/// The pid as a signal target; pids 0 and 1 are never targets (0 would mean our own group).
fn target(pid: u32) -> Option<i32> {
    i32::try_from(pid).ok().filter(|p| *p > 1)
}

fn kill_ok(pid: i32, sig: i32) -> bool {
    // SAFETY: kill(2) takes plain integers and has no memory effects.
    let r = unsafe { libc::kill(pid, sig) };
    r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn process_alive(pid: u32) -> bool {
    target(pid).is_some_and(|p| kill_ok(p, 0))
}

fn group_alive(pgid: u32) -> bool {
    target(pgid).is_some_and(|p| kill_ok(-p, 0))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupState {
    Gone,
    Live,
    Replaced,
    Unknown,
}

fn owner_path(exit_path: &std::path::Path) -> PathBuf {
    let mut path = exit_path.as_os_str().to_os_string();
    path.push(".owner");
    PathBuf::from(path)
}

/// The marker is an inert argument of the wrapper, not an environment variable or command text.
/// It distinguishes a restored wrapper from an unrelated process that later received its pid.
fn new_owner(spec: &Spawn) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nonce = format!(
        "{}:{:?}:{}:{}",
        std::process::id(),
        SystemTime::now(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        spec.exit_path.display()
    );
    format!("ferret-owner-{}", ferret_core::sha256_hex(nonce.as_bytes()))
}

/// `kill(-pgid, 0)` counts unreaped zombies. The kernel's tables (`procinfo`: no process is started) say who
/// is in the group and in what state; the leader's argument vector is read only when a live group leader
/// needs an ownership check. `Unknown` is a table the kernel would not give.
fn group_state(pgid: u32, owner: Option<&str>, own_leader: bool) -> GroupState {
    if !group_alive(pgid) {
        return GroupState::Gone;
    }
    let Some(members) = procinfo::group(pgid) else { return GroupState::Unknown };
    // The kernel says the group is alive and no member can be listed: the table is not telling, which is not "gone".
    if members.is_empty() {
        return GroupState::Unknown;
    }
    if members.iter().all(|m| m.zombie) {
        return GroupState::Gone;
    }
    let leader = members.iter().any(|m| m.pid == pgid && !m.zombie);
    if !leader || own_leader {
        return GroupState::Live;
    }
    let Some(owner) = owner else { return GroupState::Replaced };
    // A leader that is exiting can briefly show no command line, so a mismatch is confirmed by a second
    // look before it is believed.
    let mut unreadable = false;
    for attempt in 0..2 {
        match procinfo::info(pgid) {
            // The wrapper can disappear between the membership snapshot and this lookup. A missing leader
            // cannot be a replacement leader; the next poll checks the remaining members again. A zombie
            // has no original argv, and does not mean its pid was reused.
            None if !process_alive(pgid) => return GroupState::Live,
            Some(leader) if leader.zombie => return GroupState::Live,
            _ => {}
        }
        match procinfo::command_line(pgid) {
            Some(line) if line.args.iter().any(|argument| argument == owner) => return GroupState::Live,
            Some(_) => unreadable = false,
            None => unreadable = true,
        }
        if attempt == 0 {
            std::thread::sleep(Duration::from_millis(30));
        }
    }
    // A command line the kernel would not give is not a different one: the group cannot be told from a
    // replacement, which is not the same as being one.
    if unreadable {
        GroupState::Unknown
    } else {
        GroupState::Replaced
    }
}

fn signal_group(pgid: u32, sig: i32) {
    if let Some(p) = target(pgid) {
        kill_ok(-p, sig);
    }
}

/// Removes a leftover file of an earlier command so that the new one starts from nothing.
fn remove_stale(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub fn spawn(sandbox: &Sandbox, spec: &Spawn) -> io::Result<Running> {
    spawn_with(How::Sandboxed(sandbox), spec)
}

/// Like [`spawn`], but runs `launcher` instead of the sandboxed wrapper: `/bin/bash -c '"$@" 2>&1; echo $? >&2'`
/// with the launcher's program and arguments as `$@`, so they reach the program as the argv they are and
/// no shell reads them. The caller is responsible for what the program does: nothing here confines it.
/// `spec.script` is not run (the launcher's arguments carry whatever the program should run); output,
/// status, process group, pid record and owner marker are as for [`spawn`]. A `launcher.remote_stop` is
/// called with the signal whenever the group is signalled, and with KILL when the armed `Running` is dropped.
pub fn spawn_launched(launcher: &Launcher, spec: &Spawn) -> io::Result<Running> {
    spawn_with(How::Launched(launcher), spec)
}

enum How<'a> {
    Sandboxed(&'a Sandbox),
    Launched(&'a Launcher),
}

fn spawn_with(how: How<'_>, spec: &Spawn) -> io::Result<Running> {
    // Asked first: a command that cannot be given room leaves nothing behind.
    let nproc = match &how {
        How::Sandboxed(sandbox) => sandbox.nproc_limit().map_err(io::Error::other)?,
        How::Launched(_) => None,
    };
    let pid_file = pid_path(&spec.out_path);
    for stale in [&spec.out_path, &spec.exit_path, &pid_file, &owner_path(&spec.exit_path)] {
        remove_stale(stale)?;
    }
    let out = private_file_options().create_new(true).append(true).open(&spec.out_path)?;
    let exit = private_file_options().create_new(true).write(true).open(&spec.exit_path)?;
    let owner = new_owner(spec);
    {
        use std::io::Write;
        let mut marker = private_file_options().create_new(true).write(true).open(owner_path(&spec.exit_path))?;
        marker.write_all(owner.as_bytes())?;
        marker.sync_data()?;
    }
    let extra_tmpdir = match &how {
        How::Sandboxed(sandbox) if sandbox.mode() == ferret_core::config::SandboxMode::Seatbelt => {
            let _ = std::fs::create_dir_all(sandbox.tmp_dir());
            (!spec.env.iter().any(|(k, _)| k == "TMPDIR")).then(|| sandbox.tmp_dir().to_path_buf())
        }
        _ => None,
    };
    let (program, args, remote_stop) = match how {
        How::Sandboxed(sandbox) => {
            let wrapper = seatbelt_wrapper(sandbox, &spec.script);
            let (program, mut args) = sandbox.command(&wrapper);
            args.push(spec.script.clone());
            args.push(owner.clone());
            (program, args, None)
        }
        How::Launched(launcher) => {
            let mut args = vec!["-c".to_string(), LAUNCH_WRAPPER.to_string(), owner.clone(), launcher.program.clone()];
            args.extend(launcher.args.iter().cloned());
            ("/bin/bash".to_string(), args, launcher.remote_stop.clone())
        }
    };
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args).env_clear().envs(&spec.env).current_dir(&spec.cwd);
    if let Some(tmpdir) = extra_tmpdir {
        cmd.env("TMPDIR", tmpdir);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::from(out)).stderr(Stdio::from(exit)).process_group(0).kill_on_drop(false);
    if let Some(limit) = nproc {
        // SAFETY: the hook only calls setrlimit(2), which is safe between fork and exec.
        unsafe {
            cmd.pre_exec(move || procinfo::set_nproc(limit));
        }
    }
    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = std::fs::remove_file(owner_path(&spec.exit_path));
            return Err(error);
        }
    };
    let pid =
        child.id().ok_or_else(|| io::Error::other("the command exited before it could be tracked; run it again"))?;
    let started_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let running = Running {
        pid,
        out_path: spec.out_path.clone(),
        exit_path: spec.exit_path.clone(),
        started_ms,
        child: Some(child),
        ended: None,
        armed: true,
        over: false,
        start: process_start(pid),
        members: Vec::new(),
        owner: Some(owner),
        remote_stop,
        max_memory_bytes: default_max_memory_bytes(),
    };
    recorded(running, &pid_file)
}

/// Writes the command's pid record. A command that cannot be recorded would be unknown after a crash,
/// so it is not left running: dropping the armed `Running` kills its group, and the spawn fails.
fn recorded(running: Running, pid_file: &Path) -> io::Result<Running> {
    let record =
        PidRecord { pid: running.pid, start: running.start.clone(), members: Vec::new(), owner: this_process() };
    match write_pid_record(pid_file, &record) {
        Ok(()) => Ok(running),
        Err(e) => {
            let _ = std::fs::remove_file(pid_file);
            running.remove_owner();
            Err(io::Error::new(e.kind(), format!("its pid record {} could not be written: {e}", pid_file.display())))
        }
    }
}

impl Running {
    /// A command started by an earlier run of this program.
    pub fn adopt(pid: u32, out_path: PathBuf, exit_path: PathBuf, started_ms: u64) -> Running {
        let owner = std::fs::read_to_string(owner_path(&exit_path))
            .ok()
            .filter(|s| s.starts_with("ferret-owner-") && !s.chars().any(char::is_whitespace));
        let (child, ended, start, members) = (None, None, None, Vec::new());
        Running {
            pid,
            out_path,
            exit_path,
            started_ms,
            child,
            ended,
            armed: false,
            over: false,
            start,
            members,
            owner,
            remote_stop: None,
            max_memory_bytes: default_max_memory_bytes(),
        }
    }

    /// Configure the optional process-group memory limit checked during [`Running::wait`].
    pub fn with_max_memory_bytes(mut self, max_memory_bytes: Option<u64>) -> Running {
        self.max_memory_bytes = max_memory_bytes;
        self
    }

    /// Update the optional process-group memory limit checked during [`Running::wait`].
    pub fn set_max_memory_bytes(&mut self, max_memory_bytes: Option<u64>) {
        self.max_memory_bytes = max_memory_bytes;
    }

    /// Current optional process-group memory limit in bytes.
    pub fn max_memory_bytes(&self) -> Option<u64> {
        self.max_memory_bytes
    }

    /// Ends the drop guard: the command's group is now somebody else's to stop.
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Whether any process of the command's group is alive, the leader or not. Unreaped zombies do
    /// not count (their file descriptors are closed: a zombie-only group is complete). Once the
    /// leader has ended and the group has been seen empty the answer stays `false` and the drop
    /// guard is off: the group id may be reused from then on, so it is not probed or signalled
    /// again. A recorded group id that now belongs to a different leader is not this command's: it
    /// counts as gone and `poll` reports [`Ended::TrackingFailed`] from then on.
    pub fn group_alive(&mut self) -> bool {
        if self.over {
            return false;
        }
        if self.poll().is_none() {
            return true;
        }
        match group_state(self.pid, self.owner.as_deref(), self.child.is_some()) {
            GroupState::Live | GroupState::Unknown => true,
            GroupState::Gone => {
                self.over = true;
                self.armed = false;
                false
            }
            GroupState::Replaced => {
                self.ended = Some(Ended::TrackingFailed(REPLACED.to_string()));
                self.over = true;
                self.armed = false;
                false
            }
        }
    }

    /// Keeps the pid record able to identify the group once its leader is gone: when none of the
    /// members recorded so far is left in the group, the processes now in it are recorded instead.
    fn record_members(&mut self) {
        if self.members.iter().any(|(pid, start)| is_member(self.pid, *pid, start)) {
            return;
        }
        let members = group_members(self.pid);
        if members == self.members {
            return;
        }
        let pid_file = pid_path(&self.out_path);
        let record = PidRecord { pid: self.pid, start: self.start.clone(), members, owner: this_process() };
        if let Err(e) = write_pid_record(&pid_file, &record) {
            let path = pid_file.display();
            tracing::warn!(
                pid = self.pid,
                "pid record {path} not updated ({e}); after a crash this group would not be recognised"
            );
        }
        self.members = record.members;
    }

    /// The status the exit file holds; `signal` is the signal of the reaped leader, if any.
    fn read_status(&self, signal: Option<i32>) -> Ended {
        let text = std::fs::read_to_string(&self.exit_path).unwrap_or_default();
        let text = text.trim();
        if text.is_empty() {
            return signal.map_or(Ended::Unknown, Ended::Signal);
        }
        // The status line is written last, by the wrapper shell, so when it is there the command did
        // start; what precedes it is the shell's own notice (`Killed: 9`) and is not a failure.
        let last = text.lines().next_back().unwrap_or_default().trim();
        match last.parse::<i32>() {
            Ok(n) if (0..=255).contains(&n) => Ended::Exit(n),
            _ => Ended::Failed(text.to_string()),
        }
    }

    pub fn poll(&mut self) -> Option<Ended> {
        if let Some(e) = &self.ended {
            return Some(e.clone());
        }
        let (gone, signal) = match self.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => (true, status.signal()),
                Ok(None) => (false, None),
                Err(_) => (!process_alive(self.pid), None),
            },
            // An adopted pid can belong to an unrelated process by now (the owner marker tells), and
            // a group with nothing but zombies left has no leader to wait for.
            None => match group_state(self.pid, self.owner.as_deref(), false) {
                GroupState::Replaced => {
                    let e = Ended::TrackingFailed(REPLACED.to_string());
                    self.ended = Some(e.clone());
                    self.over = true;
                    self.armed = false;
                    return Some(e);
                }
                GroupState::Gone => (true, None),
                GroupState::Live | GroupState::Unknown => (!process_alive(self.pid), None),
            },
        };
        if !gone {
            return None;
        }
        // The leader is reaped: from here on the pid is only a group id, never an owned child.
        self.child = None;
        let e = self.read_status(signal);
        self.ended = Some(e.clone());
        Some(e)
    }

    pub async fn wait(&mut self, cancel: &CancellationToken, deadline: Option<Duration>, max_bytes: u64) -> WaitEnd {
        self.wait_with(cancel, deadline, max_bytes, self.max_memory_bytes, false).await
    }

    /// Like [`Running::wait`], with an explicit optional process-group memory ceiling in bytes.
    pub async fn wait_bounded(
        &mut self,
        cancel: &CancellationToken,
        deadline: Option<Duration>,
        max_bytes: u64,
        max_memory_bytes: Option<u64>,
    ) -> WaitEnd {
        self.wait_with(cancel, deadline, max_bytes, max_memory_bytes, false).await
    }

    /// Like [`Running::wait`], but the command is over only when its whole process group is gone;
    /// `Ended` then carries the leader's status.
    pub async fn wait_group(
        &mut self,
        cancel: &CancellationToken,
        deadline: Option<Duration>,
        max_bytes: u64,
    ) -> WaitEnd {
        self.wait_with(cancel, deadline, max_bytes, self.max_memory_bytes, true).await
    }

    /// Like [`Running::wait_group`], with an explicit optional process-group memory ceiling in bytes.
    pub async fn wait_group_bounded(
        &mut self,
        cancel: &CancellationToken,
        deadline: Option<Duration>,
        max_bytes: u64,
        max_memory_bytes: Option<u64>,
    ) -> WaitEnd {
        self.wait_with(cancel, deadline, max_bytes, max_memory_bytes, true).await
    }

    async fn wait_with(
        &mut self,
        cancel: &CancellationToken,
        deadline: Option<Duration>,
        max_bytes: u64,
        max_memory_bytes: Option<u64>,
        whole_group: bool,
    ) -> WaitEnd {
        let start = Instant::now();
        loop {
            if let Some(e) = self.poll() {
                // Asked in either mode: seeing the group empty is what ends the drop guard.
                if !self.group_alive() || !whole_group {
                    return WaitEnd::Ended(self.poll().unwrap_or(e));
                }
                self.record_members();
            }
            if cancel.is_cancelled() {
                return WaitEnd::Cancelled;
            }
            let elapsed = start.elapsed();
            if deadline.is_some_and(|d| elapsed >= d) {
                return WaitEnd::Deadline;
            }
            if self.output_len() > max_bytes {
                return WaitEnd::TooMuchOutput;
            }
            // The memory watchdog (main's 396d768): it measures, and the caller stops the group with `terminate`,
            // whose signals are sent only to a group confirmed to be this command's (`signal_local`).
            if let Some(limit_bytes) = max_memory_bytes {
                let measured_bytes = group_memory_bytes(self.pid);
                if measured_bytes > limit_bytes {
                    return WaitEnd::TooMuchMemory { measured_bytes, limit_bytes };
                }
            }
            let step = match elapsed {
                e if e < Duration::from_secs(1) => FAST_POLL,
                e if e < LONG_WAIT => POLL,
                _ => SLOW_POLL,
            };
            tokio::select! {
                () = cancel.cancelled() => {}
                () = tokio::time::sleep(step) => {}
            }
        }
    }

    pub async fn terminate(&mut self, grace: Duration) -> Ended {
        self.terminate_within(grace, u64::MAX).await
    }

    /// Like [`Running::terminate`], but the grace period is over as soon as the output file is larger
    /// than `max_bytes`: a command that ignores TERM must not go on writing until the grace has run out.
    pub async fn terminate_within(&mut self, grace: Duration, max_bytes: u64) -> Ended {
        if let Some(e) = self.poll().filter(|_| !self.group_alive()) {
            return e;
        }
        if !self.signal(libc::SIGTERM) {
            return Ended::TrackingFailed(UNINSPECTABLE.to_string());
        }
        let until = Instant::now() + grace;
        loop {
            let ended = self.poll().is_some();
            if (ended && !self.group_alive()) || Instant::now() >= until || self.output_len() > max_bytes {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if self.group_alive() {
            return self.kill().await;
        }
        self.poll().unwrap_or(Ended::Unknown)
    }

    /// SIGKILLs the whole group at once (no TERM, no grace: used when the command must stop writing
    /// now) and waits for the leader and the group to go. A group that survives the KILL, or that
    /// cannot be inspected safely, is reported as [`Ended::TrackingFailed`].
    pub async fn kill(&mut self) -> Ended {
        if self.group_alive() {
            if let Some(remote) = self.remote_stop.clone() {
                let _ = tokio::task::spawn_blocking(move || {
                    call_remote_stop_awaiting(&remote, libc::SIGKILL);
                })
                .await;
            }
            if self.group_alive() && !self.signal_local(libc::SIGKILL) {
                return Ended::TrackingFailed(UNINSPECTABLE.to_string());
            }
        }
        let limit = Instant::now() + KILL_SETTLE;
        loop {
            let ended = self.poll().is_some();
            if (ended && !self.group_alive()) || Instant::now() >= limit {
                break;
            }
            // Re-send SIGKILL in case a descendant forked right as the previous SIGKILL landed.
            if !self.signal_local(libc::SIGKILL) {
                return Ended::TrackingFailed(UNINSPECTABLE.to_string());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        match self.poll() {
            Some(end) if !self.group_alive() => end,
            _ => Ended::TrackingFailed(
                "the process group has not stopped after KILL; its effects may still continue".to_string(),
            ),
        }
    }

    /// Reap any detached/orphan process(es) remaining in this command's process group after the
    /// leader has exited. Sends `SIGKILL` to `-pgid` (and invokes `remote_stop` when present) and
    /// waits for the group to disappear. Returns the number of live member PIDs observed before
    /// reaping (`0` when the group was already empty).
    pub async fn reap_strays(&mut self) -> Result<usize, String> {
        if !self.group_alive() {
            return Ok(0);
        }
        let count = procinfo::group(self.pid).map_or(0, |m| m.iter().filter(|p| !p.zombie).count()).max(1);
        // `kill` signals only a group confirmed to be this command's (`signal_local`), as `terminate` does.
        match self.kill().await {
            Ended::TrackingFailed(reason) => Err(reason),
            _ => Ok(count),
        }
    }

    /// Signals the group when it is confirmed to be this command's own; `false` when it could not be
    /// confirmed (a different leader holds the id, or the process table could not be read).
    fn signal(&mut self, signal: i32) -> bool {
        // The command runs elsewhere: it is stopped there whether or not its local client is still here.
        // The local client is left to end with the command (so that its status is the command's), and only
        // a KILL is sent to it too, which is what a client that does not end after that needs.
        if let Some(remote) = &self.remote_stop {
            (remote.0)(signal);
            if signal != libc::SIGKILL {
                return true;
            }
        }
        self.signal_local(signal)
    }

    fn signal_local(&self, signal: i32) -> bool {
        match group_state(self.pid, self.owner.as_deref(), self.child.is_some()) {
            GroupState::Gone => true,
            GroupState::Live => {
                signal_group(self.pid, signal);
                true
            }
            // A table the kernel would not give does not stop a command that must stop (a fork bomb is
            // what fills it): the group is signalled unless its leader is known to be another process.
            GroupState::Unknown if !self.leader_replaced() => {
                signal_group(self.pid, signal);
                true
            }
            GroupState::Replaced | GroupState::Unknown => false,
        }
    }

    /// Whether the leader recorded at spawn has been replaced by another process under the same id: its
    /// start time was read and is not the one the pid has now. A child of this process cannot be replaced
    /// while it is unreaped.
    fn leader_replaced(&self) -> bool {
        if self.child.is_some() {
            return false;
        }
        match (self.start.as_deref(), process_start(self.pid)) {
            (Some(recorded), Some(now)) => recorded != now,
            _ => false,
        }
    }

    pub(crate) fn remove_owner(&self) {
        let _ = std::fs::remove_file(owner_path(&self.exit_path));
    }

    pub fn output_len(&self) -> u64 {
        std::fs::metadata(&self.out_path).map(|m| m.len()).unwrap_or(0)
    }

    /// The first `max` bytes of the output file and the file's size when it was opened.
    pub fn read_output_capped(&self, max: u64) -> io::Result<(Vec<u8>, u64)> {
        use std::io::Read;
        let f = std::fs::File::open(&self.out_path)?;
        let len = f.metadata()?.len();
        let mut buf = Vec::new();
        f.take(max).read_to_end(&mut buf)?;
        Ok((buf, len))
    }

    pub fn read_output(&self, from: u64) -> io::Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(&self.out_path)?;
        if from >= f.metadata()?.len() {
            return Ok(Vec::new());
        }
        f.seek(SeekFrom::Start(from))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferret_core::config::{SandboxCfg, SandboxMode};
    use std::path::Path;

    struct Fx {
        _dir: tempfile::TempDir,
        root: PathBuf,
        sb: Sandbox,
    }

    fn fx_with(mode: SandboxMode) -> Fx {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        for d in ["ws", "tmp", "home"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        let cfg = SandboxCfg { mode, ..SandboxCfg::default() };
        let sb = Sandbox::new(&cfg, &root.join("ws"), &root.join("tmp"), &root.join("home"), None).expect("sandbox");
        Fx { _dir: dir, root, sb }
    }

    fn fx() -> Fx {
        fx_with(SandboxMode::None)
    }

    impl Fx {
        fn spec(&self, script: &str) -> Spawn {
            let env = [("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")]
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            Spawn {
                script: script.to_string(),
                cwd: self.root.clone(),
                env,
                out_path: self.root.join("out"),
                exit_path: self.root.join("exit"),
            }
        }

        fn start(&self, script: &str) -> Running {
            spawn(&self.sb, &self.spec(script)).expect("spawn")
        }

        fn pidfile(&self) -> PathBuf {
            self.root.join("tmp/pids")
        }
    }

    fn never() -> CancellationToken {
        CancellationToken::new()
    }

    async fn finish(r: &mut Running) -> Ended {
        match r.wait(&never(), Some(Duration::from_secs(20)), u64::MAX).await {
            WaitEnd::Ended(e) => e,
            other => panic!("expected the command to end, got {other:?}"),
        }
    }

    fn alive(pid: i32) -> bool {
        // SAFETY: signal 0 only tests for existence.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Waits until the file holds `n` pids (one per line).
    async fn read_pids(path: &Path, n: usize) -> Vec<i32> {
        for _ in 0..200 {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            let pids: Vec<i32> = text.lines().filter_map(|l| l.trim().parse().ok()).collect();
            if pids.len() >= n {
                return pids;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("pids never appeared in {}", path.display());
    }

    async fn assert_gone(pids: &[i32]) {
        for _ in 0..200 {
            if pids.iter().all(|p| !alive(*p)) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let left: Vec<_> = pids.iter().filter(|p| alive(**p)).collect();
        panic!("processes survived: {left:?}");
    }

    /// Kills the group of a test command that was disarmed or adopted, whatever the test left running.
    struct GroupCleanup {
        pid: u32,
    }

    impl GroupCleanup {
        fn for_running(running: &Running) -> Self {
            Self { pid: running.pid }
        }
    }

    impl Drop for GroupCleanup {
        fn drop(&mut self) {
            signal_group(self.pid, libc::SIGKILL);
        }
    }

    /// Like `finish`, but the command is over only when its whole process group is.
    async fn finish_group(r: &mut Running) -> Ended {
        match r.wait_group(&never(), Some(Duration::from_secs(20)), u64::MAX).await {
            WaitEnd::Ended(e) => e,
            other => panic!("expected the command to end, got {other:?}"),
        }
    }

    async fn leader_exited(running: &mut Running) {
        for _ in 0..200 {
            running.poll();
            if running.poll().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the wrapper did not exit");
    }

    /// A group that cannot be inspected is still signalled (the kernel's table refused: the thread-local
    /// stands for that), and a command that is the child of this process is never taken for a replacement.
    #[tokio::test]
    async fn a_group_that_cannot_be_inspected_is_still_stopped() {
        let f = fx();
        let pids = f.root.join("tmp/pids");
        let mut running = f.start(&format!(
            "sleep 300 & echo $! >> {}; sleep 300 & echo $! >> {}; wait",
            pids.display(),
            pids.display()
        ));
        let members = read_pids(&pids, 2).await;
        procinfo::UNREADABLE.with(|u| u.set(true));
        assert_eq!(group_state(running.pid, running.owner.as_deref(), true), GroupState::Unknown);
        let ended = running.terminate(Duration::from_millis(300)).await;
        procinfo::UNREADABLE.with(|u| u.set(false));
        assert!(!matches!(ended, Ended::TrackingFailed(_)), "{ended:?}");
        assert_gone(&members).await;
        assert!(!group_alive(running.pid));
    }

    /// An adopted command (nothing here owns its pid) is signalled on an unreadable table unless its recorded
    /// leader is known to have been replaced.
    #[tokio::test]
    async fn an_unreadable_table_signals_an_adopted_group_unless_its_leader_was_replaced() {
        let f = fx();
        let pids = f.root.join("tmp/pids");
        let mut first = f.start(&format!("sleep 300 & echo $! >> {}; wait", pids.display()));
        let members = read_pids(&pids, 1).await;
        let (pid, start) = (first.pid, first.start.clone());
        first.disarm();
        let cleanup = GroupCleanup::for_running(&first);
        // Another process's pid record: the leader's start time differs from the process that has the id.
        let mut replaced = Running::adopt(pid, f.root.join("out"), f.root.join("exit"), 0);
        replaced.start = Some("1.000000".to_string());
        procinfo::UNREADABLE.with(|u| u.set(true));
        let refused = replaced.signal(libc::SIGKILL);
        // procinfo is unreadable here, so a start time cannot be compared: the record cannot say "replaced".
        let mut adopted = Running::adopt(pid, f.root.join("out"), f.root.join("exit"), 0);
        adopted.start = start;
        let sent = adopted.signal(libc::SIGKILL);
        procinfo::UNREADABLE.with(|u| u.set(false));
        assert!(refused && sent, "an unreadable table must not stop a group from being signalled");
        drop(cleanup);
        assert_gone(&members).await;
        // With the table readable, the replaced record is refused and nothing is signalled.
        let mut second = f.start(&format!("sleep 300 & echo $! >> {}; wait", f.root.join("tmp/pids2").display()));
        let members = read_pids(&f.root.join("tmp/pids2"), 1).await;
        second.disarm();
        let cleanup = GroupCleanup::for_running(&second);
        // No owner marker of its own: the pid cannot be told from another process's but by its start time.
        let mut stale = Running::adopt(second.pid, f.root.join("stale-out"), f.root.join("stale-exit"), 0);
        stale.start = Some("1.000000".to_string());
        assert!(stale.leader_replaced());
        assert!(!stale.signal(libc::SIGKILL), "a group whose leader was replaced is never signalled");
        assert!(members.iter().all(|p| alive(*p)));
        drop(cleanup);
        assert_gone(&members).await;
    }

    /// Inspecting and stopping a group starts no process: in a process that may not fork at all, a command
    /// started earlier is still found and stopped. (The inner test runs in a child process of the test binary,
    /// whose process limit is lowered; the outer one runs it.)
    #[test]
    fn a_full_process_table_does_not_stop_a_command_from_being_stopped() {
        if std::env::var_os("FERRET_TEST_NO_FORK_ROOM").is_some() {
            return;
        }
        let exe = std::env::current_exe().expect("the test binary");
        let out = std::process::Command::new(exe)
            .args(["--exact", "proc::tests::inspection_and_kill_without_fork_room", "--nocapture", "--test-threads=1"])
            .env("FERRET_TEST_NO_FORK_ROOM", "1")
            .output()
            .expect("run the inner test");
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }

    #[tokio::test]
    async fn inspection_and_kill_without_fork_room() {
        if std::env::var_os("FERRET_TEST_NO_FORK_ROOM").is_none() {
            return;
        }
        let f = fx();
        let pids = f.root.join("tmp/pids");
        let mut running = f.start(&format!("sleep 300 & echo $! >> {}; wait", pids.display()));
        let members = read_pids(&pids, 1).await;
        // No process may be made from here on.
        procinfo::set_nproc(1).expect("lower the limit");
        assert!(std::process::Command::new("/usr/bin/true").spawn().is_err(), "a process could still be started");
        assert!(running.group_alive());
        assert_eq!(group_state(running.pid, running.owner.as_deref(), true), GroupState::Live);
        let ended = running.terminate(Duration::from_millis(300)).await;
        assert!(!matches!(ended, Ended::TrackingFailed(_)), "{ended:?}");
        assert_gone(&members).await;
        assert!(!group_alive(running.pid));
    }

    /// A sandboxed command's RLIMIT_NPROC leaves the daemon room: a loop that forks until it cannot stops at the
    /// limit, with the shell's own sentence, and the group is stopped afterwards.
    #[tokio::test]
    async fn a_command_cannot_fill_the_process_table() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical");
        for d in ["ws", "tmp", "home"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        // A headroom that leaves the command 300 processes beyond the ones this user has now.
        let base = procinfo::nproc_base().expect("a base limit");
        // SAFETY: geteuid takes no arguments.
        let mine = procinfo::user_tasks(unsafe { libc::geteuid() }).expect("the user's processes");
        let headroom = u32::try_from(base.saturating_sub(mine).saturating_sub(300)).expect("headroom");
        let cfg = SandboxCfg { mode: SandboxMode::None, nproc_headroom: headroom, ..SandboxCfg::default() };
        let sb = Sandbox::new(&cfg, &root.join("ws"), &root.join("tmp"), &root.join("home"), None).expect("sandbox");
        let limit = sb.nproc_limit().expect("room").expect("a limit");
        assert!(limit <= base.saturating_sub(u64::from(headroom)).max(1));
        let f = Fx { _dir: dir, root, sb };
        let mut running = f.start("for i in $(seq 1 400); do /bin/sleep 60 & done; wait");
        let end = running.wait(&never(), Some(Duration::from_secs(20)), u64::MAX).await;
        let out = String::from_utf8_lossy(&running.read_output(0).expect("output")).to_string();
        let ended = running.terminate(Duration::from_millis(300)).await;
        assert!(!matches!(ended, Ended::TrackingFailed(_)), "{ended:?}");
        assert!(out.contains("Resource temporarily unavailable"), "{end:?}: {out}");
        // The default leaves a 256 headroom and a configured 0 sets nothing.
        let cfg = SandboxCfg { mode: SandboxMode::None, nproc_headroom: 0, ..SandboxCfg::default() };
        let none =
            Sandbox::new(&cfg, &f.root.join("ws"), &f.root.join("tmp"), &f.root.join("home"), None).expect("sandbox");
        assert_eq!(none.nproc_limit(), Ok(None));
    }

    #[tokio::test]
    async fn leader_exit_does_not_finish_a_live_group_or_lose_late_output() {
        let f = fx();
        let mut running = f.start("(sleep 1; echo late) & echo first; exit 7");
        let _cleanup = GroupCleanup::for_running(&running);
        leader_exited(&mut running).await;
        assert_eq!(running.poll(), Some(Ended::Exit(7)), "the leader's status is retained");
        assert!(running.group_alive(), "a surviving descendant still owns the output");
        assert_eq!(finish_group(&mut running).await, Ended::Exit(7));
        assert!(!running.group_alive());
        assert_eq!(running.read_output(0).expect("read"), b"first\nlate\n");
    }

    #[tokio::test]
    async fn termination_still_reaches_descendants_after_the_wrapper_exits() {
        let f = fx();
        let script = format!("(trap '' TERM; sleep 300) & echo $! > {}; exit 4", f.pidfile().display());
        let mut running = f.start(&script);
        let _cleanup = GroupCleanup::for_running(&running);
        let pids = read_pids(&f.pidfile(), 1).await;
        leader_exited(&mut running).await;
        assert!(running.group_alive());
        let end = running.terminate(Duration::from_millis(100)).await;
        assert_eq!(end, Ended::Exit(4), "retain the already known shell status");
        assert_gone(&pids).await;
        assert!(running.poll().is_some());
    }

    #[tokio::test]
    async fn late_descendant_output_is_still_subject_to_the_output_limit() {
        let f = fx();
        let script =
            format!("(sleep 0.4; head -c 5000 /dev/zero; sleep 300) & echo $! > {}; exit 0", f.pidfile().display());
        let mut running = f.start(&script);
        let _cleanup = GroupCleanup::for_running(&running);
        let pids = read_pids(&f.pidfile(), 1).await;
        leader_exited(&mut running).await;
        assert_eq!(running.wait_group(&never(), Some(Duration::from_secs(10)), 2000).await, WaitEnd::TooMuchOutput);
        assert_eq!(running.terminate(Duration::from_millis(100)).await, Ended::Exit(0));
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn adopted_group_keeps_late_output_after_its_leader_is_reaped() {
        let f = fx();
        let mut running = f.start("(sleep 1; echo late) & echo first; exit 6");
        let _cleanup = GroupCleanup::for_running(&running);
        leader_exited(&mut running).await;
        let mut adopted =
            Running::adopt(running.pid, running.out_path.clone(), running.exit_path.clone(), running.started_ms);
        running.disarm();
        drop(running);
        assert_eq!(adopted.poll(), Some(Ended::Exit(6)));
        assert!(adopted.group_alive());
        assert_eq!(finish_group(&mut adopted).await, Ended::Exit(6));
        assert_eq!(adopted.read_output(0).expect("read"), b"first\nlate\n");
    }

    #[tokio::test]
    async fn adopting_a_replacement_group_leader_never_signals_it() {
        use std::os::unix::process::CommandExt;
        struct Other(std::process::Child);
        impl Drop for Other {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let f = fx();
        let mut other = Other(
            std::process::Command::new("/bin/sleep").arg("300").process_group(0).spawn().expect("spawn unrelated"),
        );
        let spec = f.spec("");
        std::fs::write(&spec.out_path, "").expect("output");
        std::fs::write(&spec.exit_path, "0\n").expect("status");
        std::fs::write(owner_path(&spec.exit_path), "ferret-owner-old-job").expect("owner");
        let mut adopted = Running::adopt(other.0.id(), spec.out_path, spec.exit_path, 0);
        assert!(matches!(adopted.poll(), Some(Ended::TrackingFailed(reason)) if reason.contains("different leader")));
        assert!(matches!(adopted.terminate(Duration::ZERO).await, Ended::TrackingFailed(_)));
        assert!(other.0.try_wait().expect("probe unrelated").is_none(), "the unrelated leader was not signalled");
    }

    #[tokio::test]
    async fn a_zombie_only_group_is_complete_without_waiting_for_its_reaper() {
        use std::os::unix::process::CommandExt;
        struct Reap(std::process::Child);
        impl Drop for Reap {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let f = fx();
        let child = Reap(std::process::Command::new("/usr/bin/true").process_group(0).spawn().expect("spawn"));
        let pid = child.0.id();
        for _ in 0..100 {
            if group_state(pid, None, false) == GroupState::Gone {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(group_alive(pid), "the unreaped zombie still owns a numeric process-group id");
        assert_eq!(group_state(pid, None, false), GroupState::Gone);
        let spec = f.spec("");
        std::fs::write(&spec.out_path, "").expect("output");
        std::fs::write(&spec.exit_path, "0\n").expect("status");
        let mut adopted = Running::adopt(pid, spec.out_path, spec.exit_path, 0);
        assert_eq!(adopted.poll(), Some(Ended::Exit(0)));
    }

    /// Background children and grandchildren, then `tail`. Their pids go to the pid file.
    fn tree(f: &Fx, tail: &str) -> String {
        let p = f.pidfile();
        let p = p.display();
        format!("sleep 300 & echo $! >> {p}; (sleep 300 & echo $! >> {p}); {tail}")
    }

    #[tokio::test]
    async fn exit_codes_and_outcomes() {
        let f = fx();
        let mut r = f.start("echo hello");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert_eq!(r.read_output(0).expect("read"), b"hello\n");
        assert_eq!(Ended::Exit(0).outcome(), "exit 0");

        let f = fx();
        let mut r = f.start("exit 3");
        assert_eq!(finish(&mut r).await, Ended::Exit(3));
        assert_eq!(Ended::Exit(3).outcome(), "exit 3");
        // Once ended, it stays ended.
        assert_eq!(r.poll(), Some(Ended::Exit(3)));
        assert_eq!(r.poll(), Some(Ended::Exit(3)));
        assert_eq!(r.terminate(Duration::from_millis(100)).await, Ended::Exit(3));
    }

    #[test]
    fn outcome_texts() {
        assert_eq!(Ended::Signal(9).outcome(), "killed by signal 9 (KILL)");
        assert_eq!(Ended::Signal(15).outcome(), "killed by signal 15 (TERM)");
        assert_eq!(Ended::Signal(40).outcome(), "killed by signal 40");
        assert_eq!(Ended::Unknown.outcome(), "ended without a status");
        assert_eq!(Ended::Failed("x".into()).outcome(), "could not start");
        assert_eq!(Ended::TrackingFailed("x".into()).outcome(), "process tracking failed");
    }

    #[tokio::test]
    async fn exit_128_and_255_are_exit_codes_and_above_128_has_a_fact() {
        for (code, want_fact) in [(128, false), (255, true)] {
            let f = fx();
            let mut r = f.start(&format!("exit {code}"));
            let end = finish(&mut r).await;
            assert_eq!(end, Ended::Exit(code));
            assert_eq!(end.outcome(), format!("exit {code}"));
            assert_eq!(end.fact().is_some(), want_fact);
        }
        let fact = Ended::Exit(137).fact().expect("fact");
        assert!(fact.contains("128+N") && fact.contains("here signal 9 (KILL)"), "{fact}");
        assert!(Ended::Exit(128 + 31).fact().expect("fact").contains("here signal 31"));
        // 255 - 128 is not a signal number: the convention is stated, no signal is claimed.
        for code in [255, 128 + MAX_SIGNAL + 1] {
            let fact = Ended::Exit(code).fact().expect("fact");
            assert!(fact.contains("128+N conventionally means") && !fact.contains("here signal"), "{fact}");
            assert!(fact.contains(&format!("{} is not a signal number", code - 128)), "{fact}");
        }
        assert!(Ended::Signal(9).fact().is_none() && Ended::Exit(3).fact().is_none());
    }

    #[tokio::test]
    async fn output_is_interleaved_in_write_order() {
        let f = fx();
        let mut r = f.start("echo one; echo two >&2; echo three; echo four >&2");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert_eq!(r.read_output(0).expect("read"), b"one\ntwo\nthree\nfour\n");
    }

    #[tokio::test]
    async fn killed_by_signal_and_missing_command() {
        let f = fx();
        // The inner shell dies of the signal; the wrapper survives and reports 137 as an exit code.
        let mut r = f.start("kill -9 $$");
        assert_eq!(finish(&mut r).await, Ended::Exit(137));

        // The leader itself killed by a signal is a signal.
        let f = fx();
        let mut r = f.start("kill -9 $PPID");
        assert_eq!(finish(&mut r).await, Ended::Signal(9));

        let f = fx();
        let mut r = f.start("definitely-not-a-command-xyz");
        assert_eq!(finish(&mut r).await, Ended::Exit(127));
        assert!(String::from_utf8_lossy(&r.read_output(0).expect("read")).contains("not found"));
    }

    #[tokio::test]
    async fn output_written_just_before_exit_is_complete() {
        let f = fx();
        let mut r = f.start("for i in $(seq 1 3000); do echo line$i; done; echo last >&2; exit 4");
        assert_eq!(finish(&mut r).await, Ended::Exit(4));
        let text = String::from_utf8(r.read_output(0).expect("read")).expect("utf-8");
        assert_eq!(text.lines().count(), 3001);
        assert!(text.ends_with("line3000\nlast\n"));
        assert_eq!(r.output_len(), text.len() as u64);
    }

    #[tokio::test]
    async fn status_file_failure_text_is_reported() {
        let f = fx();
        let (out, exit) = (f.root.join("o"), f.root.join("e"));
        std::fs::write(&out, "").expect("write");
        // A pid that is certainly gone.
        let mut gone = std::process::Command::new("/usr/bin/true").spawn().expect("spawn");
        gone.wait().expect("wait");
        let pid = gone.id();
        let cases = [
            ("", Ended::Unknown),
            ("0\n", Ended::Exit(0)),
            ("5\n", Ended::Exit(5)),
            ("127\n", Ended::Exit(127)),
            ("128\n", Ended::Exit(128)),
            ("130\n", Ended::Exit(130)),
            ("137\n", Ended::Exit(137)),
            ("255\n", Ended::Exit(255)),
            ("256\n", Ended::Failed("256".into())),
            ("sandbox-exec: bad profile\n", Ended::Failed("sandbox-exec: bad profile".into())),
            ("bash: line 1: 77 Killed: 9  /bin/bash -c \"$0\"\n137\n", Ended::Exit(137)),
        ];
        for (text, want) in cases {
            std::fs::write(&exit, text).expect("write");
            let mut r = Running::adopt(pid, out.clone(), exit.clone(), 0);
            assert_eq!(r.poll(), Some(want), "exit file {text:?}");
        }
    }

    #[tokio::test]
    async fn wait_ends_by_deadline_cancel_and_size() {
        let f = fx();
        let mut r = f.start("sleep 30");
        let t = Instant::now();
        assert_eq!(r.wait(&never(), Some(Duration::from_millis(300)), u64::MAX).await, WaitEnd::Deadline);
        assert!(t.elapsed() >= Duration::from_millis(300) && t.elapsed() < Duration::from_secs(5));
        // wait kills nothing.
        assert!(r.poll().is_none());
        let end = r.terminate(Duration::from_secs(2)).await;
        assert_eq!(end, Ended::Signal(15));

        let f = fx();
        let mut r = f.start("sleep 30");
        let token = never();
        let t2 = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            t2.cancel();
        });
        assert_eq!(r.wait(&token, None, u64::MAX).await, WaitEnd::Cancelled);
        assert!(r.poll().is_none());
        r.terminate(Duration::from_secs(2)).await;

        let f = fx();
        let mut r = f.start("while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done");
        assert_eq!(r.wait(&never(), Some(Duration::from_secs(20)), 10_000).await, WaitEnd::TooMuchOutput);
        assert!(r.output_len() > 10_000);
        assert!(r.poll().is_none());
        r.terminate(Duration::from_secs(2)).await;
        assert!(r.poll().is_some());
    }

    #[tokio::test]
    async fn a_term_ignoring_writer_is_killed_at_once_and_the_read_is_bounded() {
        let f = fx();
        let script = "trap '' TERM; while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done";
        let mut r = f.start(script);
        assert_eq!(r.wait(&never(), Some(Duration::from_secs(20)), 5_000).await, WaitEnd::TooMuchOutput);
        let t = Instant::now();
        r.kill().await;
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert!(!r.group_alive());
        let (kept, size) = r.read_output_capped(5_000).expect("read");
        assert_eq!(kept.len(), 5_000);
        assert!(size >= 5_000);
    }

    #[tokio::test]
    async fn the_group_outlives_its_leader_and_is_still_tracked() {
        let f = fx();
        let p = f.pidfile();
        let mut r = f.start(&format!("sleep 300 & echo $! >> {}", p.display()));
        let pids = read_pids(&p, 1).await;
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert!(r.group_alive());
        // `wait_group` does not report the end while the child lives.
        assert_eq!(r.wait_group(&never(), Some(Duration::from_millis(300)), u64::MAX).await, WaitEnd::Deadline);
        // terminate acts on the group although the leader is gone.
        r.terminate(Duration::from_secs(2)).await;
        assert_gone(&pids).await;
        assert!(!r.group_alive());

        let mut r = f.start("sleep 0.5 & exit 3");
        assert_eq!(
            r.wait_group(&never(), Some(Duration::from_secs(20)), u64::MAX).await,
            WaitEnd::Ended(Ended::Exit(3))
        );
        assert!(!r.group_alive());
    }

    #[tokio::test]
    async fn dropping_an_armed_running_kills_its_group_and_a_disarmed_one_does_not() {
        let f = fx();
        let r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        drop(r);
        assert_gone(&pids).await;

        let f = fx();
        let mut r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        r.disarm();
        let pid = r.pid;
        drop(r);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(pids.iter().all(|p| alive(*p)));
        let mut adopted = Running::adopt(pid, f.root.join("out"), f.root.join("exit"), 0);
        adopted.terminate(Duration::from_secs(2)).await;
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn the_pid_record_names_the_leader_and_its_start_time() {
        let f = fx();
        let mut r = f.start("sleep 300");
        let record = read_pid_record(&pid_path(&r.out_path)).expect("record");
        let me = std::process::id();
        let owner = Some((me, process_start(me).expect("own start time")));
        assert_eq!(record, PidRecord { pid: r.pid, start: process_start(r.pid), members: Vec::new(), owner });
        assert!(record.start.is_some());
        // The record says it is this process's; one with another owner, or none, is not.
        assert!(record.is_ours());
        assert!(!PidRecord { owner: Some((me, "1.000000".to_string())), ..record.clone() }.is_ours());
        assert!(!PidRecord { owner: None, ..record }.is_ours());
        r.terminate(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn a_command_whose_pid_record_cannot_be_written_is_stopped() {
        let f = fx();
        let r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        let e = recorded(r, &f.root.join("missing/j1.pid")).expect_err("no record, no command");
        assert!(e.to_string().contains("pid record") && e.to_string().contains("could not be written"), "{e}");
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn once_the_leader_has_exited_the_pid_record_names_who_is_in_the_group() {
        let f = fx();
        let p = f.pidfile();
        // A subshell outlives the leader until the test lets it go, then starts a long sleep and exits. The go file,
        // not a fixed delay, orders the first refresh before the long sleep: on a loaded machine a refresh more than a
        // second late would record the subshell and the sleep together, and the live sleep would keep that record.
        let go = f.root.join("go");
        let mut r = f.start(&format!(
            "(while [ ! -e {go} ]; do sleep 0.05; done; sleep 300 & echo $! >> {p}) & echo $! >> {p}",
            go = go.display(),
            p = p.display()
        ));
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        let path = pid_path(&r.out_path);
        assert!(read_pid_record(&path).expect("record").members.is_empty());
        assert_eq!(r.wait_group(&never(), Some(Duration::from_millis(50)), u64::MAX).await, WaitEnd::Deadline);
        let subshell = u32::try_from(read_pids(&p, 1).await[0]).expect("pid");
        let record = read_pid_record(&path).expect("record");
        assert_eq!((record.pid, &record.start), (r.pid, &r.start));
        assert!(record.members.contains(&(subshell, process_start(subshell).expect("start"))), "{record:?}");

        // When the recorded members are gone and the group is not, the record names who is in it now.
        std::fs::write(&go, b"").expect("go");
        let sleeper = read_pids(&p, 2).await[1];
        let want = vec![(
            u32::try_from(sleeper).expect("pid"),
            process_start(u32::try_from(sleeper).expect("pid")).expect("start"),
        )];
        let mut record = record;
        for _ in 0..100 {
            if record.members == want {
                break;
            }
            assert_eq!(r.wait_group(&never(), Some(Duration::from_millis(100)), u64::MAX).await, WaitEnd::Deadline);
            record = read_pid_record(&path).expect("record");
        }
        assert_eq!(record.members, want);

        // A record that names neither a live leader nor a live member of the group is not acted on …
        let stranger = PidRecord { members: vec![(want[0].0, "1.000000".to_string())], ..record.clone() };
        assert_eq!(kill_recorded_group(&stranger), RecordedGroup::Unconfirmed);
        assert!(alive(sleeper));
        // … one whose member is still there is, although the leader is long gone.
        assert_eq!(kill_recorded_group(&record), RecordedGroup::Killed);
        assert_gone(&[sleeper]).await;
        assert_eq!(kill_recorded_group(&record), RecordedGroup::Gone);
        assert!(!r.group_alive());
    }

    #[tokio::test]
    async fn a_finished_command_is_over_for_good_and_no_longer_guarded() {
        let f = fx();
        let mut r = f.start("exit 0");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        // Seen ended with an empty group: nothing is probed or signalled through this pid again.
        assert!(r.over && !r.armed);
        assert!(!r.group_alive());
        assert_eq!(r.terminate(Duration::from_millis(100)).await, Ended::Exit(0));

        // The same after we stopped it.
        let mut r = f.start("sleep 300");
        r.terminate(Duration::from_secs(2)).await;
        assert!(r.over && !r.armed);

        // A leader that left processes behind is not over, and dropping it still kills them.
        let p = f.pidfile();
        let mut r = f.start(&format!("sleep 300 & echo $! >> {}", p.display()));
        let pids = read_pids(&p, 1).await;
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert!(r.group_alive() && r.armed && !r.over);
        drop(r);
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn terminate_within_ends_the_grace_period_when_the_output_passes_the_limit() {
        let f = fx();
        // Quiet until TERM has been sent and ignored, then it writes without end.
        let script = "trap '' TERM; sleep 1; while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done";
        let mut r = f.start(script);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let t = Instant::now();
        r.terminate_within(Duration::from_secs(60), 5_000).await;
        assert!(t.elapsed() < Duration::from_secs(20), "the grace period was waited out: {:?}", t.elapsed());
        assert!(r.output_len() > 5_000);
        assert!(!r.group_alive());
    }

    #[tokio::test]
    async fn terminate_kills_the_whole_tree() {
        let f = fx();
        let mut r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        assert!(pids.iter().all(|p| alive(*p)));
        let end = r.terminate(Duration::from_secs(2)).await;
        assert!(matches!(end, Ended::Signal(_)), "{end:?}");
        assert_gone(&pids).await;
        assert!(!alive(r.pid as i32));
    }

    #[tokio::test]
    async fn a_launched_program_gets_its_arguments_as_an_argv_and_its_status_is_recorded() {
        let f = fx();
        let launcher = Launcher {
            program: "/usr/bin/printf".to_string(),
            args: ["[%s]\\n", "a b", "$(echo injected)", "'; echo no; '", "--privileged", "x\ny"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            remote_stop: None,
        };
        let mut r = spawn_launched(&launcher, &f.spec("ignored by a launcher")).expect("spawn");
        let end = r.wait(&never(), Some(Duration::from_secs(10)), u64::MAX).await;
        assert_eq!(end, WaitEnd::Ended(Ended::Exit(0)));
        let out = String::from_utf8_lossy(&r.read_output(0).expect("read")).to_string();
        assert_eq!(out, "[a b]\n[$(echo injected)]\n['; echo no; ']\n[--privileged]\n[x\ny]\n");
        // The launcher's environment is the one it was given, not ours.
        let launcher = Launcher { program: "/usr/bin/env".to_string(), args: vec![], remote_stop: None };
        let mut r = spawn_launched(&launcher, &f.spec("")).expect("spawn");
        r.wait(&never(), Some(Duration::from_secs(10)), u64::MAX).await;
        let env = String::from_utf8_lossy(&r.read_output(0).expect("read")).to_string();
        assert!(env.contains("PATH=/usr/bin:/bin:/usr/sbin:/sbin") && !env.contains("CARGO"), "{env}");
    }

    #[tokio::test]
    async fn remote_stop_is_called_with_term_and_then_kill_when_the_local_client_ignores_term() {
        let f = fx();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let launcher = Launcher {
            program: "/bin/sh".to_string(),
            args: vec!["-c".into(), "trap '' TERM; sleep 30".into()],
            remote_stop: Some(RemoteStop(Arc::new(move |sig| log.lock().expect("lock").push(sig)))),
        };
        let mut r = spawn_launched(&launcher, &f.spec("")).expect("spawn");
        let end = r.terminate(Duration::from_millis(300)).await;
        assert!(matches!(end, Ended::Signal(_) | Ended::Exit(_)), "{end:?}");
        let sigs = seen.lock().expect("lock").clone();
        assert_eq!(sigs.first(), Some(&libc::SIGTERM), "{sigs:?}");
        assert!(sigs.contains(&libc::SIGKILL), "{sigs:?}");
        assert!(!alive(r.pid as i32));
        // A running that is dropped while armed has its command stopped in the box too.
        seen.lock().expect("lock").clear();
        let r = spawn_launched(&launcher, &f.spec("")).expect("spawn");
        drop(r);
        assert_eq!(*seen.lock().expect("lock"), [libc::SIGKILL]);
    }

    #[tokio::test]
    async fn kill_awaits_remote_stop_before_returning_while_drop_does_not_await() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let f = fx();
        let finished = Arc::new(AtomicBool::new(false));
        let drop_saw_await = Arc::new(AtomicBool::new(false));
        let kill_saw_await = Arc::new(AtomicBool::new(false));
        let (fin, drop_flag, kill_flag) = (finished.clone(), drop_saw_await.clone(), kill_saw_await.clone());
        let launcher = Launcher {
            program: "/bin/sh".to_string(),
            args: vec!["-c".into(), "sleep 30".into()],
            remote_stop: Some(RemoteStop(Arc::new(move |sig| {
                if awaiting_remote_stop() {
                    kill_flag.store(true, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(80));
                    fin.store(true, Ordering::SeqCst);
                } else if sig == libc::SIGKILL {
                    drop_flag.store(true, Ordering::SeqCst);
                }
            }))),
        };
        let mut r = spawn_launched(&launcher, &f.spec("")).expect("spawn");
        let _ = r.kill().await;
        assert!(kill_saw_await.load(Ordering::SeqCst));
        assert!(finished.load(Ordering::SeqCst), "kill must not return before remote_stop completes");
        assert!(!drop_saw_await.load(Ordering::SeqCst));
        let r2 = spawn_launched(&launcher, &f.spec("")).expect("spawn");
        drop(r2);
        assert!(drop_saw_await.load(Ordering::SeqCst), "Drop runs non-awaiting remote_stop");
    }

    #[tokio::test]
    async fn cancellation_leaves_no_survivors() {
        let f = fx();
        let mut r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        let token = never();
        token.cancel();
        assert_eq!(r.wait(&token, None, u64::MAX).await, WaitEnd::Cancelled);
        r.terminate(Duration::from_secs(2)).await;
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn deadline_leaves_no_survivors() {
        let f = fx();
        let mut r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        assert_eq!(r.wait(&never(), Some(Duration::from_millis(200)), u64::MAX).await, WaitEnd::Deadline);
        r.terminate(Duration::from_secs(2)).await;
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn output_limit_leaves_no_survivors() {
        let f = fx();
        let mut r = f.start(&tree(&f, "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done"));
        let pids = read_pids(&f.pidfile(), 2).await;
        assert_eq!(r.wait(&never(), Some(Duration::from_secs(20)), 5_000).await, WaitEnd::TooMuchOutput);
        r.terminate(Duration::from_secs(2)).await;
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn a_process_that_ignores_term_is_killed_after_the_grace_period() {
        let f = fx();
        let p = f.pidfile();
        let script = format!("trap '' TERM; echo $$ >> {p}; while :; do sleep 1; done", p = p.display());
        let mut r = f.start(&script);
        let pids = read_pids(&p, 1).await;
        let t = Instant::now();
        let end = r.terminate(Duration::from_millis(400)).await;
        assert!(t.elapsed() >= Duration::from_millis(400), "returned before the grace period: {:?}", t.elapsed());
        assert!(matches!(end, Ended::Signal(_)), "{end:?}");
        assert_gone(&pids).await;
        assert!(!group_alive(r.pid));
    }

    #[tokio::test]
    async fn environment_is_exactly_what_was_given() {
        let f = fx();
        let mut spec = f.spec("env");
        spec.env.insert("FOO".into(), "bar baz".into());
        let mut r = spawn(&f.sb, &spec).expect("spawn");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        let text = String::from_utf8(r.read_output(0).expect("read")).expect("utf-8");
        let mut names: Vec<&str> = text.lines().filter_map(|l| l.split_once('=').map(|(k, _)| k)).collect();
        names.retain(|n| !["PWD", "SHLVL", "_", "OLDPWD"].contains(n));
        names.sort_unstable();
        assert_eq!(names, ["FOO", "PATH"]);
        assert!(text.contains("FOO=bar baz\n"));
    }

    #[tokio::test]
    async fn working_directory_is_used() {
        let f = fx();
        let mut spec = f.spec("pwd -P");
        spec.cwd = f.root.join("ws");
        let mut r = spawn(&f.sb, &spec).expect("spawn");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert_eq!(
            String::from_utf8(r.read_output(0).expect("read")).expect("utf-8"),
            format!("{}\n", f.root.join("ws").display())
        );
        let mut spec = f.spec("true");
        spec.cwd = f.root.join("missing");
        assert!(spawn(&f.sb, &spec).is_err());
    }

    #[tokio::test]
    async fn output_can_be_read_while_running() {
        let f = fx();
        let mut r = f.start("echo first; sleep 1; echo second");
        for _ in 0..200 {
            if r.output_len() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(r.read_output(0).expect("read"), b"first\n");
        assert!(r.poll().is_none());
        let seen = r.output_len();
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert_eq!(r.read_output(seen).expect("read"), b"second\n");
        assert_eq!(r.read_output(0).expect("read"), b"first\nsecond\n");
        assert!(r.read_output(r.output_len()).expect("read").is_empty());
        assert!(r.read_output(10_000).expect("read").is_empty());
    }

    #[tokio::test]
    async fn adopt_picks_up_a_running_command() {
        let f = fx();
        let mut r = f.start("echo started; sleep 1; echo done; exit 5");
        let (pid, out, exit, ms) = (r.pid, r.out_path.clone(), r.exit_path.clone(), r.started_ms);
        r.disarm();
        drop(r);
        let mut adopted = Running::adopt(pid, out, exit, ms);
        assert!(adopted.poll().is_none());
        let end = adopted.wait(&never(), Some(Duration::from_secs(20)), u64::MAX).await;
        assert_eq!(end, WaitEnd::Ended(Ended::Exit(5)));
        assert_eq!(adopted.read_output(0).expect("read"), b"started\ndone\n");
    }

    #[tokio::test]
    async fn adopted_commands_can_be_terminated_as_a_group() {
        let f = fx();
        let mut r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        let (pid, out, exit, ms) = (r.pid, r.out_path.clone(), r.exit_path.clone(), r.started_ms);
        r.disarm();
        drop(r);
        let mut adopted = Running::adopt(pid, out, exit, ms);
        assert!(adopted.poll().is_none());
        adopted.terminate(Duration::from_secs(2)).await;
        assert!(adopted.poll().is_some());
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn scripts_reach_bash_intact() {
        let f = fx();
        let script = "x='a \"quoted\" it'\"'\"'s'\nprintf '%s|' \"$x\" '$HOME' \"$((1+2))\"\necho\n";
        let mut r = f.start(script);
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert_eq!(String::from_utf8(r.read_output(0).expect("read")).expect("utf-8"), "a \"quoted\" it's|$HOME|3|\n");
    }

    #[tokio::test]
    async fn output_status_and_pid_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let f = fx();
        let mut r = f.start("echo hi");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // `spawn` writes the pid record and only a job table removes it, so it is there after the command ends.
        for p in [f.root.join("out"), f.root.join("exit"), pid_path(&f.root.join("out"))] {
            assert_eq!(mode(&p), 0o600, "{}", p.display());
        }
    }

    #[tokio::test]
    async fn leftover_files_of_the_same_name_are_never_appended_to() {
        let f = fx();
        let mut r = f.start("echo one; exit 1");
        assert_eq!(finish(&mut r).await, Ended::Exit(1));
        let mut r = f.start("echo two");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert_eq!(r.read_output(0).expect("read"), b"two\n");
        // Even a stale file that holds a plausible status does not leak into the new command.
        let f = fx();
        std::fs::write(f.root.join("out"), "stale output\n").expect("write");
        std::fs::write(f.root.join("exit"), "9\n").expect("write");
        let mut r = f.start("echo fresh");
        assert_eq!(finish(&mut r).await, Ended::Exit(0));
        assert_eq!(r.read_output(0).expect("read"), b"fresh\n");
    }

    #[tokio::test]
    async fn works_under_the_seatbelt_sandbox() {
        if !Path::new("/usr/bin/sandbox-exec").exists() {
            return;
        }
        let f = fx_with(SandboxMode::Seatbelt);
        let mut spec = f.spec("echo inside > made.txt; echo to-out; cat /Users/nonexistent-dir-xyz/x; exit 7");
        spec.cwd = f.root.join("ws");
        let mut r = spawn(&f.sb, &spec).expect("spawn");
        assert_eq!(finish(&mut r).await, Ended::Exit(7));
        assert_eq!(std::fs::read_to_string(f.root.join("ws/made.txt")).expect("read"), "inside\n");
        assert!(String::from_utf8_lossy(&r.read_output(0).expect("read")).starts_with("to-out\n"));
        // The group dies as a group under the sandbox as well.
        let mut r = f.start(&tree(&f, "wait"));
        let pids = read_pids(&f.pidfile(), 2).await;
        r.terminate(Duration::from_secs(2)).await;
        assert_gone(&pids).await;
    }
    #[test]
    fn external_groups_checkpoint_members_and_never_adopt_an_unconfirmed_group() {
        use std::os::unix::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let mut child =
            std::process::Command::new("/bin/bash").args(["-c", "sleep 60 & wait"]).process_group(0).spawn().unwrap();
        let path = dir.path().join("j1.pid");
        let mut tracked = ExternalGroup::track(child.id(), path.clone()).unwrap();
        for _ in 0..100 {
            tracked.refresh().unwrap();
            if read_pid_record(&path).is_some_and(|r| r.members.len() >= 2) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let record = read_pid_record(&path).unwrap();
        assert!(record.members.len() >= 2);
        let mut stranger = ExternalGroup {
            path: dir.path().join("j2.pid"),
            record: PidRecord { start: Some("wrong".into()), members: vec![], ..record.clone() },
            over: false,
        };
        assert!(stranger.refresh().is_err());
        assert_eq!(stranger.stop(), RecordedGroup::Unconfirmed);
        assert!(child.try_wait().unwrap().is_none());
        assert_eq!(tracked.stop(), RecordedGroup::Killed);
        child.wait().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn external_leaderless_group_record_is_recovered_by_the_job_sweep() {
        use std::os::unix::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let release = dir.path().join("release");
        let script = format!("sleep 60 & while [ ! -f '{}' ]; do sleep 0.01; done", release.display());
        let mut child = std::process::Command::new("/bin/bash").args(["-c", &script]).process_group(0).spawn().unwrap();
        let path = dir.path().join("j1.pid");
        let mut tracked = ExternalGroup::track(child.id(), path.clone()).unwrap();
        for _ in 0..100 {
            tracked.refresh().unwrap();
            if read_pid_record(&path).is_some_and(|r| r.members.len() >= 2) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::write(&release, b"go").unwrap();
        child.wait().unwrap();
        tracked.refresh().unwrap();
        let mut record = read_pid_record(&path).unwrap();
        assert!(record.members.iter().any(|(pid, _)| *pid != record.pid));
        record.owner = None;
        write_external_record(&path, &record).unwrap();
        let recovered = crate::jobs::clear_leftovers(dir.path());
        assert_eq!(recovered.len(), 1);
        assert!(recovered[0].killed);
        assert!(!recovered[0].left_running);
        assert!(!path.exists());
        tracked.over = true;
    }

    #[test]
    fn linux_proc_memory_parsers_and_fact_format() {
        let rollup = "00400000-7fff0000 ---p 00000000 00:00 0          [rollup]\nRss:               24576 kB\nPss:               12340 kB\nShared_Clean:      12236 kB\n";
        assert_eq!(parse_smaps_rollup_pss_bytes(rollup), Some(12_340 * 1024));
        assert_eq!(parse_smaps_rollup_pss_bytes("Rss: 100 kB\n"), None);
        assert_eq!(parse_statm_rss_bytes("10000 2048 512 32 0 1500 0\n", 4096), Some(2048 * 4096));
        assert_eq!(parse_statm_rss_bytes("10000\n", 4096), None);
        assert_eq!(
            memory_limit_fact(18 * 1024 * 1024 + 512, 8 * 1024 * 1024),
            "killed: memory limit (19 MiB exceeded 8 MiB — harness guard, not target OOM evidence)"
        );
    }

    #[tokio::test]
    async fn process_group_memory_watchdog_detects_allocating_descendant() {
        let f = fx();
        let pidfile = f.pidfile();
        let script = format!(
            "(/bin/bash -c 'x=0123456789abcdef0123456789abcdef; for ((i=0; i<20; i++)); do x=\"$x$x\"; done; sleep 30') & echo $! > {}; wait",
            pidfile.display()
        );
        let limit = 8 * 1024 * 1024;
        let mut r = f.start(&script).with_max_memory_bytes(Some(limit));
        let pids = read_pids(&pidfile, 1).await;
        let end = r.wait(&never(), Some(Duration::from_secs(15)), u64::MAX).await;
        match end {
            WaitEnd::TooMuchMemory { measured_bytes, limit_bytes } => {
                assert_eq!(limit_bytes, limit);
                assert!(measured_bytes > limit, "measured {measured_bytes} <= {limit}");
            }
            other => panic!("expected TooMuchMemory, got {other:?}"),
        }
        r.terminate(Duration::from_secs(2)).await;
        assert_gone(&pids).await;
    }

    #[tokio::test]
    async fn reap_strays_sigkills_detached_children_after_leader_exit_and_returns_zero_when_clean() {
        let f = fx();
        let pidfile = f.pidfile();
        let script = format!("(trap '' TERM; sleep 300) & echo $! > {}; echo done; exit 0", pidfile.display());
        let mut r = f.start(&script);
        let _cleanup = GroupCleanup::for_running(&r);
        let pids = read_pids(&pidfile, 1).await;
        leader_exited(&mut r).await;
        assert_eq!(r.poll(), Some(Ended::Exit(0)));
        assert!(r.group_alive(), "detached child should still be alive before reap_strays");

        let reaped = r.reap_strays().await.expect("reap_strays");
        assert!(reaped >= 1, "expected >= 1 reaped stray, got {reaped}");
        assert_gone(&pids).await;
        assert!(!r.group_alive());
        assert_eq!(r.poll(), Some(Ended::Exit(0)), "leader exit status preserved");
        assert_eq!(r.reap_strays().await.expect("second reap_strays"), 0);

        // Clean command with no strays returns 0.
        let mut clean = f.start("echo ok");
        assert_eq!(finish(&mut clean).await, Ended::Exit(0));
        assert_eq!(clean.reap_strays().await.expect("clean reap_strays"), 0);
    }
}
