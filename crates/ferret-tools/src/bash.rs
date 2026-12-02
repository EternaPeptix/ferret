//! `bash` and the job tools.
//!
//! CONTRACT.
//!
//! ## `bash`
//! Pack-enabled command guards reject known interactive/unbounded patterns before a spawn. They
//! are hygiene checks rather than shell containment; arbitrary scripts remain subject to sandbox,
//! output, cancellation and time limits. Optional idle_timeout_s terminates a silent foreground call.
//! `description` (optional string) labels the call for whoever reads the transcript (the trained
//! dialect's `description`); it is accepted and never read here, and has no effect on running.
//! 1. `cwd`: `ctx.sandbox.resolve`, must be an existing directory (else an error sentence); default
//!    the session's shell directory (`ctx.shell`, a [`ShellState`]) when it is set and still a
//!    directory, else `ctx.workspace`. When it was set and is no longer a directory the call runs in
//!    the workspace, the state is cleared and the result has the fact `shell directory reset to the
//!    workspace ({old} no longer exists)`. A `box_exec` launch uses neither.
//! 2. `ctx.jobs.allocate()`, then `proc::spawn` with the script as given after the prefix
//!    `trap 'pwd -P >| "$FERRET_SHELL_CWD" 2>/dev/null' EXIT; ` (same line, so line numbers in shell
//!    errors are the script's), environment `ctx.sandbox.env(<this process's environment>)` overlaid
//!    with `ctx.env` and `FERRET_SHELL_CWD` = `{tmp_dir}/.shell-cwd-{job id}`. Neither the prefix nor the
//!    variable is used for `background` or a launch. A script that sets its own EXIT trap just does not
//!    move the shell directory.
//! 3. `background: true` → `ctx.jobs.register(...)` and return at once: outcome
//!    `started as job {id}`, body `(running in the background — job_wait("{id}") returns its output)`,
//!    meta `META_JOB`.
//! 4. Otherwise wait (`Running::wait`) with deadline = `timeout_s` if given, else
//!    `cfg.bash_foreground_s`, and `cfg.max_output_bytes`:
//!    - ended → outcome `Ended::outcome()`, fact `{seconds:.1}s`, `Body::Raw(whole output)`, meta
//!      `META_EXIT_CODE` or `META_SIGNAL`. Status `Ok` for exit 0, `Error` otherwise. The output and
//!      status files are deleted.
//!    - `timeout_s` was given and elapsed → `terminate_within(cfg.kill_grace_s, cfg.max_output_bytes)`
//!      (the grace period ends early when the output passes the limit); status `Timeout`, outcome
//!      `stopped after {n}s (timeout_s)`, the output so far as `Body::Raw`.
//!    - no `timeout_s` and the foreground limit elapsed → register as a job; status `Ok`, outcome
//!      `still running after {n}s — now job {id}`, `Body::Raw(output so far)`, meta `META_JOB`. The
//!      job's read position starts after what was just shown.
//!    - cancelled → `terminate`; status `Interrupted`, outcome `interrupted`, output so far.
//!    - too much output → the group is SIGKILLed at once (a command that ignores TERM would keep
//!      writing through a grace period); status `Error`, outcome `stopped: output passed {limit}
//!      bytes`, the first `{limit}` bytes of the output (a fact gives the file's true size). No output
//!      is ever read back beyond `max_output_bytes`.
//!    - too much memory (`ctx.jobs.max_memory_bytes()` exceeded) → `terminate_within` stops the
//!      process group; status `Error`, outcome `stopped: memory limit`, header fact `killed: memory
//!      limit ({measured} MiB exceeded {limit} MiB — harness guard, not target OOM evidence)`, and
//!      meta limit `memory limit`.
//!    - After a foreground call that ended by exit status or signal (not a timeout, not cancelled, not
//!      one that became a job, not `background`) the `FERRET_SHELL_CWD` file is read (trimmed, absolute,
//!      a directory) and deleted. When the directory differs from where the call started, it becomes
//!      the shell directory, the result has the fact `cwd now {dir}` (relative to the workspace when
//!      inside it, `.` for the workspace itself, else absolute) and meta `cwd` (`META_CWD`, absolute).
//!      A call that ends where it started (so a `cwd` given for one call without a `cd`) leaves the
//!      state alone. Read tracking uses the directory the call started in.
//!    - ended while other processes of its group still run, and they are still there after a short
//!      settle window (`GROUP_SETTLE`, for helpers bash does not wait for) → the remaining PGID is
//!      forcibly reaped with `SIGKILL` (`Running::reap_strays`), a header fact reports how many
//!      detached processes were reaped, and `META_STRAY_REAPED` (`true`) + `META_STRAY_REAPED_COUNT`
//!      are attached to the result metadata so the agent runtime can trigger an OPSEC alert.
//!      Intentionally backgrounded jobs (`background: true` or foreground-timeout promotions) are
//!      never reaped here.
//!    - `offline: true` runs the command in `ctx.sandbox.offline()` (strictly zero-network OS sandbox,
//!      failing closed when sandbox mode is `none` or on remote `box_exec` launches) with all proxy
//!      environment variables omitted.
//!    - spawn failure → error sentence with the OS error.
//! 5. When the exit status is not 0, the sandbox is in seatbelt mode and the output contains
//!    `Operation not permitted`, add the fact `sandboxed: writes only under the workspace and temp
//!    dir; network only via proxy` — a reminder, not a diagnosis.
//! 6. `wake_on` (a regular expression) makes whatever job the call leaves behind a watched one
//!    (`jobs`, "Watched output"): `Watch::new(wake_on, wake_every_s or cfg.job_wake_gap_s,
//!    cfg.job_wake_max)`, whose refusal is the error result, before anything is spawned. Every
//!    registration above passes it on (`register_watched`), so the watch starts after the output the
//!    result showed. The result of a call that leaves a watched job carries the fact `watched: you
//!    are told, and resumed if you are waiting, when its output has a line matching /{pattern}/`
//!    (for `background` the body ends with that sentence instead). `wake_on` on a command that ends
//!    in the foreground does nothing, and `wake_every_s` without `wake_on` is ignored.
//!
//! ## `run_launched`
//! `box_exec` runs commands in a container through the same procedure: `run_launched(ctx, args, launch)`
//! is steps 1 to 6 with the differences that `launch` is a [`Launch`] (a `proc::Launcher` built by ferret, the
//! directory the local launcher starts in and its whole environment). `proc::spawn_launched` is used instead
//! of `proc::spawn`; `args.cwd` is not read (the launcher carries the directory in the container); the
//! launcher's environment is the map in `launch.env` and nothing else (neither this process's, nor the
//! session's, nor the sandbox's); and the
//! `sandboxed:` reminder is not added. Jobs, timeouts, `wake_on`, output handles and `job_kill` are the
//! session's own, and killing one runs the launcher's `remote_stop`.
//!
//! ## `job_wait` / `job_kill` / `job_list`
//! `job_wait`: `ctx.jobs.wait(job, timeout_s or cfg.job_wait_s, ctx.cancel)`. Outcome: the state's
//! outcome (`running`, `exit 0`, …); facts: `job {id}`, `{bytes} new bytes` and, while running,
//! `{elapsed}s so far`; `Body::Raw(new_output)`, or `Body::Message("(no new output)")` when there is
//! none. Status `Ok` unless the job ended with a non-zero status (`Error`). While a job runs on after
//! its own command has exited, a fact gives that command's status. Once the job has settled a fact
//! names the stored output: `complete output stored as …`, or, when the job wrote more than
//! `max_output_bytes`, `the first {limit} bytes of output are stored as …`; and the settled job's
//! `detail`, when it has one, is a fact too (stopped for the output limit, the rest of the output
//! discarded, storage failure).
//! `job_kill`: `ctx.jobs.kill`, same rendering, outcome prefixed by what happened.
//! `job_list`: one line per job: `{id}  {state}  {elapsed}s  {output_bytes} bytes  {command (≤ 120
//! chars)}`, or `(no jobs)`; the state of a job that runs on after its own command has exited is
//! `running (the command itself has exited: {status})`, and a job whose watch can still report has
//! `, watched for /{pattern}/` after `running`.
//! An unknown job id is an error result carrying the table's sentence.
//!
//! Tests required (real processes, sandbox mode `none`, through `crate::execute` so that the
//! envelope and the stored output are exercised): exit 0 / non-zero with the right status, facts and
//! meta; stderr captured in order; `cwd`; bad `cwd`; `timeout_s` stops and reports; foreground limit
//! promotes to a job and `job_wait` then returns only the rest; `background`; cancel; output limit;
//! job tools incl. unknown id; a long output is stored whole and the result is a cut with a handle;
//! `wake_on` on a background call and on a promoted one (the watch starts after what was shown), a
//! refused pattern runs nothing, `job_list` names the watch; the shell directory: `cd` persists across
//! calls, a removed directory resets with the fact, `exit 3` after `cd` still moves it, a timeout / a
//! job / `background` does not, `cwd` given then `cd` moves it, a plain `cwd` does not, error line
//! numbers are unchanged, a script's own EXIT trap disables it (and the session restores it from the
//! log: `session::tests`).

use crate::jobs::{JobState, JobView, Watch};
use crate::proc::{self, Ended, Running, Spawn, WaitEnd};
use crate::{params, Body, Tool, ToolCtx, ToolOutput};
use async_trait::async_trait;
use ferret_core::config::SandboxMode;
use ferret_core::event::{ToolClass, ToolSpec, ToolStatus, META_CWD, META_EXIT_CODE, META_JOB, META_SIGNAL};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Shown when a command failed under the seatbelt profile with a permission error.
const SANDBOX_REMINDER: &str = "sandboxed: writes only under the workspace and temp dir; network only via proxy";
/// Shown when an `offline: true` command failed under the seatbelt profile with a permission error.
const SANDBOX_OFFLINE_REMINDER: &str =
    "sandboxed (offline): writes only under the workspace and temp dir; all network access is disabled";

/// Maximum explicit per-command timeout or idle watchdog accepted by `bash` / `box_exec` (24 hours).
/// Session cancellation and time budgets remain the outer guard.
pub const MAX_TIMEOUT_S: u64 = 86_400;

/// How long a foreground command's process group gets to empty after its leader has exited before
/// what is left of it is handed over as a job.
const GROUP_SETTLE: Duration = Duration::from_millis(200);

/// The session's shell directory: where a `bash` call without `cwd` runs. `None` until a call has
/// left the shell somewhere (then the workspace is used).
#[derive(Debug, Default)]
pub struct ShellState {
    cwd: Mutex<Option<PathBuf>>,
}

impl ShellState {
    /// The directory the shell was left in, if one is set.
    pub fn get(&self) -> Option<PathBuf> {
        self.cwd.lock().ok().and_then(|g| g.clone())
    }

    /// Sets (or, with `None`, clears) the shell directory.
    pub fn set(&self, dir: Option<PathBuf>) {
        if let Ok(mut g) = self.cwd.lock() {
            *g = dir;
        }
    }
}

/// What a call says about the shell directory, applied to its result.
#[derive(Default)]
struct ShellNote {
    /// Facts for the result header, in order.
    facts: Vec<String>,
    /// Meta `cwd`: the directory the call left the shell in.
    cwd: Option<String>,
}

/// The command as it is run: it records where it ends in `$FERRET_SHELL_CWD`. On the script's first line,
/// so that the line numbers of shell errors stay the script's own.
fn with_cwd_trap(script: &str) -> String {
    format!("trap 'pwd -P >| \"$FERRET_SHELL_CWD\" 2>/dev/null' EXIT; {script}")
}

/// Reads and deletes the file the exit trap wrote: an absolute path of an existing directory.
fn take_shell_cwd(path: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok();
    let _ = std::fs::remove_file(path);
    let dir = PathBuf::from(text?.trim());
    (dir.is_absolute() && dir.is_dir()).then_some(dir)
}

/// A directory as the header names it: relative to the workspace when inside it, `.` for the workspace.
fn dir_text(workspace: &Path, dir: &Path) -> String {
    match dir.strip_prefix(workspace) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
        Ok(rel) => rel.display().to_string(),
        Err(_) => dir.display().to_string(),
    }
}

/// Milliseconds as seconds with one decimal.
fn secs_text(ms: u64) -> String {
    format!("{}.{}", ms / 1000, (ms % 1000) / 100)
}

fn missing_job() -> ToolOutput {
    ToolOutput::error("Give `job`, the id of the job to wait for, for example `j1`. Nothing was executed.")
}

fn add_ended_meta(out: ToolOutput, ended: &Ended) -> ToolOutput {
    match ended {
        Ended::Exit(n) => out.with_meta(META_EXIT_CODE, json!(n)),
        Ended::Signal(s) => out.with_meta(META_SIGNAL, json!(s)),
        Ended::Unknown | Ended::Failed(_) | Ended::TrackingFailed(_) => out,
    }
}

/// What a job tool returns for a view of a job: its state, how much output there was, the output
/// that is new, and — once the job has settled — where all of it is stored.
fn render(ctx: &ToolCtx, view: JobView, outcome: Option<String>) -> ToolOutput {
    let JobView { info, new_output, from: _ } = view;
    let state_text = info.state.outcome();
    let status = match &info.state {
        JobState::Ended(e) if *e != Ended::Exit(0) => ToolStatus::Error,
        _ => ToolStatus::Ok,
    };
    let body = if new_output.is_empty() {
        Body::Message("(no new output)".to_string())
    } else {
        Body::Raw(new_output.clone())
    };
    let mut out =
        ToolOutput { status, outcome: outcome.unwrap_or(state_text), more: Vec::new(), body, meta: Map::new() };
    out = out.with_more(format!("job {}", info.id)).with_more(format!("{} new bytes", new_output.len()));
    if info.state == JobState::Running {
        let elapsed = ctx.jobs.elapsed_ms(&info.id).unwrap_or(0);
        out = out.with_more(format!("{}s so far", secs_text(elapsed)));
        if let Some(leader) = ctx.jobs.leader_status(&info.id) {
            out = out.with_more(format!(
                "the command itself has exited: {}; other processes it started are still running",
                leader.outcome()
            ));
        }
    }
    out = out.with_more(format!("{} bytes of output in all", info.output_bytes));
    if let Some(blob) = ctx.jobs.output_blob(&info.id) {
        let limit = ctx.cfg.max_output_bytes;
        out = out.with_more(if info.output_bytes > limit {
            // The detail below says that the rest was discarded.
            format!("the first {limit} bytes of output are stored as {}", blob.handle())
        } else {
            format!("complete output stored as {}", blob.handle())
        });
    }
    // Why it ended, when that needs saying: stopped for its output/memory, output discarded, storage failure.
    if let Some(detail) = ctx.jobs.detail(&info.id) {
        if detail.contains("killed: memory limit (") {
            crate::add_limit(&mut out.meta, "memory limit");
        }
        out = out.with_more(detail);
    }
    out = out.with_meta(META_JOB, json!(info.id));
    match &info.state {
        JobState::Ended(e) => {
            let out = match e.fact() {
                Some(fact) => out.with_more(fact),
                None => out,
            };
            add_ended_meta(out, e)
        }
        JobState::Running | JobState::Killed => out,
    }
}

pub struct Bash;
pub struct JobWait;
pub struct JobKill;
pub struct JobList;

#[async_trait]
impl Tool for Bash {
    fn spec(&self) -> ToolSpec {
        params::spec(
            "bash",
            "Run a shell command with bash and return what it printed. stdout and stderr are captured together, in the order they were written. The complete output is always stored: when it is long you are shown its start and end, with a marker that says exactly which lines are missing and how to read them (`read` or `grep` on its handle). The result header gives the exit status. The working directory persists between calls: after `cd dir`, later commands run in `dir`. Environment variables do not persist. When no timeout is given, a command still running after the foreground limit (default 300s) is not killed — it continues as a background job (`job_wait`). To wait synchronously for a longer build, test, or solver run without polling loops, set an explicit timeout (up to 24h; the process group is killed only if it exceeds that deadline).",
            ToolClass::Exec,
            &[
                params::req("command", "string", "The command line to run."),
                params::opt("description", "string", "A few words saying what the command is for. It labels the call; it does not change what runs."),
                params::opt("timeout_s", "integer", "Synchronous deadline in seconds (1..=86400): waits inline up to this duration without auto-backgrounding, and kills the process group if exceeded. Omit to auto-promote to a background job after the foreground limit (default 300s).").min(1).max(MAX_TIMEOUT_S as i64),
                params::opt("background", "boolean", "Start the command as a background job and return immediately (default false). Use for servers and long runs; read its output with job_wait."),
                params::opt("offline", "boolean", "Run the command in a strictly zero-network OS sandbox with proxy environment variables omitted and all outbound and loopback proxy connections blocked (default false). Use when unpacking, inspecting, or executing untrusted target artifacts, archives, or PoCs. Requires an active OS sandbox (seatbelt or bubblewrap)."),
                params::opt("cwd", "string", "Directory to run this command in (default: where the last command left the shell, at first the workspace)."),
                params::opt("idle_timeout_s", "integer", "Stop a foreground command after this many seconds without output (1..=86400). Silent computation can also trigger it; omitted means no idle watchdog.").min(1).max(MAX_TIMEOUT_S as i64),
                params::opt("wake_on", "string", "For a background job: a regular expression. When a line of the job's output matches it you are told at once, with the matching lines and the handle of that part of the output, and if you had ended your turn with `job_wait` and no `job` you are resumed, as when a job ends. Use it for a fuzzer, cracker, scan or listener that runs for hours and matters only when it finds something, e.g. `(?i)crash|panic|FOUND`. Rust regex syntax, matched line by line."),
                params::opt("wake_every_s", "integer", "With `wake_on`: tell you at most once in this many seconds; lines that match in between come with the next notice (default 30).").min(1).max(3600),
            ],
        )
    }

    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        run_bash(ctx, args).await
    }
}

#[async_trait]
impl Tool for JobWait {
    fn spec(&self) -> ToolSpec {
        params::spec(
            "job_wait",
            "With `job`: wait for that background job to finish, or for the given time, and return the output it has produced since you last looked at it, together with its state (running, or its exit status). Without `job`: end your turn until something you started (a job or an agent) reports back, and be resumed with its result; use it when there is nothing useful to do until then.",
            ToolClass::Exec,
            &[
                params::opt("job", "string", "The job id, e.g. `j1`. Leave it out to end your turn until a job or agent you started reports back."),
                params::opt("reason", "string", "Without `job`: what you are waiting for, in a few words."),
                params::opt("timeout_s", "integer", "How long to wait for the job to finish before returning what there is (default 120).").min(0),
            ],
        )
    }

    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let Some(id) = args.get("job").and_then(Value::as_str) else { return missing_job() };
        let wait = args.get("timeout_s").and_then(Value::as_u64).unwrap_or(ctx.cfg.job_wait_s);
        match ctx.jobs.wait(id, Duration::from_secs(wait), &ctx.cancel).await {
            Ok(view) => render(ctx, view, None),
            Err(sentence) => ToolOutput::error(sentence),
        }
    }
}

#[async_trait]
impl Tool for JobKill {
    fn spec(&self) -> ToolSpec {
        params::spec(
            "job_kill",
            "Stop a background job and everything it started. Returns the output it produced since you last looked.",
            ToolClass::Exec,
            &[params::req("job", "string", "The job id, e.g. `j1`.")],
        )
    }

    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let Some(id) = args.get("job").and_then(Value::as_str) else { return missing_job() };
        let was_running = ctx.jobs.list().await.iter().any(|j| j.id == id && j.state == JobState::Running);
        // Its own command had already exited and only what that left running is there to stop.
        let leftovers_only = was_running && ctx.jobs.leader_status(id).is_some();
        match ctx.jobs.kill(id, Duration::from_secs(ctx.cfg.kill_grace_s)).await {
            Ok(view) => {
                let outcome = match (&view.info.state, was_running) {
                    (JobState::Running, _) => "kill sent, but the job is still running".to_string(),
                    (JobState::Killed, true) => "killed by job_kill".to_string(),
                    (state, true) if leftovers_only => {
                        format!("stopped by job_kill; the command itself had already exited: {}", state.outcome())
                    }
                    (state, true) => format!("had just ended on its own: {}", state.outcome()),
                    (state, false) => format!("already ended: {}", state.outcome()),
                };
                render(ctx, view, Some(outcome))
            }
            Err(sentence) => ToolOutput::error(sentence),
        }
    }
}

#[async_trait]
impl Tool for JobList {
    fn spec(&self) -> ToolSpec {
        params::spec("job_list", "List this session's background jobs with their state.", ToolClass::State, &[])
    }

    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let _ = args;
        let jobs = ctx.jobs.list().await;
        if jobs.is_empty() {
            return ToolOutput::ok("0 jobs", Body::Message("(no jobs)".to_string()));
        }
        let lines: Vec<String> = jobs
            .iter()
            .map(|j| {
                let elapsed = secs_text(ctx.jobs.elapsed_ms(&j.id).unwrap_or(0));
                let command = crate::preview(&j.command.replace('\n', "\\n"), 120);
                let state = match ctx.jobs.leader_status(&j.id).filter(|_| j.state == JobState::Running) {
                    Some(leader) => format!("running (the command itself has exited: {})", leader.outcome()),
                    None => j.state.outcome(),
                };
                let watched = match ctx.jobs.watching(&j.id) {
                    Some(pattern) => format!(", watched for /{}/", crate::preview(&pattern, 60)),
                    None => String::new(),
                };
                format!("{}  {}{}  {}s  {} bytes  {}", j.id, state, watched, elapsed, j.output_bytes, command)
            })
            .collect();
        ToolOutput::ok(format!("{} jobs", jobs.len()), Body::Message(lines.join("\n")))
    }
}

fn remove_files(running: &Running) {
    let _ = std::fs::remove_file(&running.out_path);
    remove_records(running);
}

/// Removes the status file and the pid record of a command that is over, and leaves its output file:
/// a record left behind would make the next daemon start take the command for a crashed one.
fn remove_records(running: &Running) {
    let _ = std::fs::remove_file(&running.exit_path);
    let _ = std::fs::remove_file(proc::pid_path(&running.out_path));
    running.remove_owner();
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// What the command wrote so far, but at most `limit` bytes, and a note when the file was longer.
/// When the file cannot be read the call says so and names the file, which is left in place.
fn read_all(running: &Running, limit: u64) -> Result<(Vec<u8>, Option<String>), String> {
    let (bytes, size) = running.read_output_capped(limit).map_err(|e| {
        format!(
            "The command ran, but its output could not be read back ({e}). Run the command again. What it wrote is left for the operator in {}, which commands and file tools cannot read.",
            running.out_path.display()
        )
    })?;
    let note = (size > bytes.len() as u64).then(|| {
        format!(
            "the command wrote {size} bytes in all; only the first {} bytes were kept and the rest was discarded",
            bytes.len()
        )
    });
    Ok((bytes, note))
}

fn is_proxy_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(upper.as_str(), "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY" | "FTP_PROXY" | "SOCKS_PROXY")
        || upper.starts_with("FERRET_PROXY")
}

/// The script's environment: the sandbox's view of ours, plus what the session adds.
/// When `offline` is true, proxy environment variables are omitted from both inherited and session envs.
fn command_env(ctx: &ToolCtx, offline: bool) -> BTreeMap<String, String> {
    let parent: BTreeMap<String, String> =
        std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect();
    let mut env = ctx.sandbox.env(&parent);
    if offline {
        env.retain(|k, _| !is_proxy_env_key(k));
    }
    for (k, v) in ctx.env.iter() {
        if offline && is_proxy_env_key(k) {
            continue;
        }
        env.insert(k.clone(), v.clone());
    }
    env
}

/// The result for a command that is over (it ended, or we stopped it).
struct Finish<'a> {
    ctx: &'a ToolCtx,
    status: ToolStatus,
    outcome: String,
    ended: &'a Ended,
    output: Vec<u8>,
    elapsed: Duration,
    facts: Vec<String>,
    /// The job that the rest of the command's process group continues as, when it left one running.
    job: Option<&'a str>,
    /// The command ran under the sandbox (so a permission error may be the sandbox's).
    sandboxed: bool,
    /// The command ran with `offline: true` (zero-network sandbox).
    offline: bool,
}

fn finish(f: Finish<'_>) -> ToolOutput {
    let Finish { ctx, status, outcome, ended, mut output, elapsed, facts, job, sandboxed, offline } = f;
    if let Ended::Failed(text) = ended {
        output.extend_from_slice(format!("\n[the command could not be started: {text}]\n").as_bytes());
    }
    if let Ended::TrackingFailed(text) = ended {
        output.extend_from_slice(format!("\n[process tracking failed: {text}]\n").as_bytes());
    }
    let mut out = ToolOutput { status, outcome, more: Vec::new(), body: Body::Raw(Vec::new()), meta: Map::new() };
    out = out.with_more(format!("{:.1}s", elapsed.as_secs_f64()));
    for fact in facts {
        out = out.with_more(fact);
    }
    if let Some(fact) = ended.fact() {
        out = out.with_more(fact);
    }
    if *ended != Ended::Exit(0)
        && sandboxed
        && ctx.sandbox.mode() == SandboxMode::Seatbelt
        && contains(&output, b"Operation not permitted")
    {
        out = out.with_more(if offline { SANDBOX_OFFLINE_REMINDER } else { SANDBOX_REMINDER });
        if contains(&output, b"cannot create temp file for here document: Operation not permitted") {
            out = out.with_more("heredoc temp file blocked under Seatbelt; use `printf` / `python3 -c` / modern bash");
        }
    }
    out.body = Body::Raw(output);
    match job {
        // No exit meta beside the job id: that pair means "the end of this job has been shown", and
        // the session would then not report the job when it settles.
        Some(id) => out.with_meta(META_JOB, json!(id)),
        None => add_ended_meta(out, ended),
    }
}

/// Tokenizes a single simple shell command, returning `None` if it contains any unquoted shell
/// metacharacters (`;`, `&`, `|`, `<`, `>`, `$`, `` ` ``, `*`, `?`, `[`, `]`, `(`, `)`, `{`, `}`,
/// newlines) or unsafe substitutions inside double quotes.
fn split_simple_command(command: &str) -> Option<Vec<String>> {
    let trimmed = command.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for sc in chars.by_ref() {
                    if sc == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(sc);
                }
                if !closed {
                    return None;
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(dc) = chars.next() {
                    match dc {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => {
                            let escaped = chars.next()?;
                            cur.push(escaped);
                        }
                        '$' | '`' => return None,
                        _ => cur.push(dc),
                    }
                }
                if !closed {
                    return None;
                }
            }
            '\\' => {
                in_token = true;
                let escaped = chars.next()?;
                cur.push(escaped);
            }
            ';' | '&' | '|' | '<' | '>' | '`' | '$' | '*' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '#' => {
                return None;
            }
            _ => {
                in_token = true;
                cur.push(c);
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    (!tokens.is_empty()).then_some(tokens)
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn single_file_after_flags(tokens: &[String]) -> Option<String> {
    let file = match tokens {
        [single] if !single.is_empty() && single != "-" => single.clone(),
        _ => return None,
    };
    Some(file)
}

fn parse_cat_target(args: &[String]) -> Option<String> {
    let mut i = 0;
    while let Some(tok) = args.get(i) {
        if tok == "--" {
            return single_file_after_flags(args.get(i + 1..)?);
        }
        if tok == "-" {
            return None;
        }
        if let Some(long) = tok.strip_prefix("--") {
            match long {
                "number" | "number-nonblank" | "squeeze-blank" | "show-ends" | "show-tabs" | "show-nonprinting"
                | "show-all" => {
                    i += 1;
                    continue;
                }
                _ => return None,
            }
        }
        if let Some(short) = tok.strip_prefix('-') {
            if short.is_empty()
                || !short.chars().all(|c| matches!(c, 'A' | 'b' | 'e' | 'E' | 'n' | 's' | 't' | 'T' | 'u' | 'v'))
            {
                return None;
            }
            i += 1;
            continue;
        }
        return single_file_after_flags(args.get(i..)?);
    }
    None
}

fn parse_head_tail_target(args: &[String]) -> Option<String> {
    let mut i = 0;
    while let Some(tok) = args.get(i) {
        if tok == "--" {
            return single_file_after_flags(args.get(i + 1..)?);
        }
        if tok == "-" {
            return None;
        }
        if let Some(long) = tok.strip_prefix("--") {
            match long {
                "quiet" | "silent" | "verbose" => {
                    i += 1;
                    continue;
                }
                "lines" | "bytes" => {
                    i += 2;
                    args.get(i - 1)?;
                    continue;
                }
                _ if long.starts_with("lines=") || long.starts_with("bytes=") => {
                    i += 1;
                    continue;
                }
                _ => return None,
            }
        }
        if let Some(short) = tok.strip_prefix('-') {
            if short.is_empty() {
                return None;
            }
            if is_digits(short) {
                i += 1;
                continue;
            }
            if let Some(first) = short.chars().next() {
                if matches!(first, 'n' | 'c' | 'b') {
                    if short.len() == 1 {
                        args.get(i + 1)?;
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
            }
            if short.chars().all(|c| matches!(c, 'q' | 'v' | 'r')) {
                i += 1;
                continue;
            }
            return None;
        }
        return single_file_after_flags(args.get(i..)?);
    }
    None
}

fn parse_nl_target(args: &[String]) -> Option<String> {
    let mut i = 0;
    while let Some(tok) = args.get(i) {
        if tok == "--" {
            return single_file_after_flags(args.get(i + 1..)?);
        }
        if tok == "-" {
            return None;
        }
        if let Some(long) = tok.strip_prefix("--") {
            if long == "no-renumber" {
                i += 1;
                continue;
            }
            if let Some((name, _)) = long.split_once('=') {
                if matches!(
                    name,
                    "body-numbering"
                        | "section-delimiter"
                        | "footer-numbering"
                        | "header-numbering"
                        | "line-increment"
                        | "join-blank-lines"
                        | "number-format"
                        | "number-separator"
                        | "starting-line-number"
                        | "number-width"
                ) {
                    i += 1;
                    continue;
                }
            }
            return None;
        }
        if let Some(short) = tok.strip_prefix('-') {
            if short == "p" {
                i += 1;
                continue;
            }
            if let Some(first) = short.chars().next() {
                if matches!(first, 'b' | 'd' | 'f' | 'h' | 'i' | 'l' | 'n' | 's' | 'v' | 'w') {
                    if short.len() == 1 {
                        args.get(i + 1)?;
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
            }
            return None;
        }
        return single_file_after_flags(args.get(i..)?);
    }
    None
}

fn parse_sed_target(args: &[String]) -> Option<String> {
    let mut saw_quiet = false;
    let mut saw_expr = false;
    let mut i = 0;
    while let Some(tok) = args.get(i) {
        if tok == "--" {
            let rest = args.get(i + 1..)?;
            if !saw_quiet {
                return None;
            }
            return if saw_expr {
                single_file_after_flags(rest)
            } else {
                match rest {
                    [_script, file] if !file.is_empty() && file != "-" => Some(file.clone()),
                    _ => None,
                }
            };
        }
        if tok == "-" {
            return None;
        }
        if let Some(long) = tok.strip_prefix("--") {
            match long {
                "quiet" | "silent" => {
                    saw_quiet = true;
                    i += 1;
                    continue;
                }
                "regexp-extended" | "posix" | "unbuffered" => {
                    i += 1;
                    continue;
                }
                "expression" => {
                    args.get(i + 1)?;
                    saw_expr = true;
                    i += 2;
                    continue;
                }
                _ if long.starts_with("expression=") => {
                    saw_expr = true;
                    i += 1;
                    continue;
                }
                _ => return None,
            }
        }
        if let Some(short) = tok.strip_prefix('-') {
            if short.is_empty() {
                return None;
            }
            let mut chars = short.chars().peekable();
            let mut took_next = false;
            while let Some(c) = chars.next() {
                match c {
                    'n' => saw_quiet = true,
                    'E' | 'r' | 'u' => {}
                    'e' => {
                        saw_expr = true;
                        if chars.peek().is_none() {
                            args.get(i + 1)?;
                            took_next = true;
                        }
                        break;
                    }
                    'l' => {
                        if chars.peek().is_none() {
                            args.get(i + 1)?;
                            took_next = true;
                        }
                        break;
                    }
                    _ => return None,
                }
            }
            i += if took_next { 2 } else { 1 };
            continue;
        }
        if !saw_quiet {
            return None;
        }
        let rest = args.get(i..)?;
        return if saw_expr {
            single_file_after_flags(rest)
        } else {
            match rest {
                [_script, file] if !file.is_empty() && file != "-" => Some(file.clone()),
                _ => None,
            }
        };
    }
    None
}

fn extract_simple_read_target(command: &str) -> Option<String> {
    let tokens = split_simple_command(command)?;
    let (cmd, rest) = tokens.split_first()?;
    let target = match cmd.as_str() {
        "cat" | "/bin/cat" => parse_cat_target(rest),
        "head" | "/usr/bin/head" => parse_head_tail_target(rest),
        "tail" | "/usr/bin/tail" => parse_head_tail_target(rest),
        "nl" | "/usr/bin/nl" => parse_nl_target(rest),
        "sed" | "/usr/bin/sed" => parse_sed_target(rest),
        _ => None,
    }?;
    // Reject tilde expansion unless ~/ or ~ (keep Path checks simple), reject obviously empty.
    (!target.is_empty()).then_some(target)
}

fn maybe_track_read(ctx: &ToolCtx, cwd: &Path, command: &str) {
    use std::io::Read as _;

    const TRACK_BYTES_CAP: u64 = 2 * 1024 * 1024;
    let Some(target) = extract_simple_read_target(command) else {
        return;
    };
    let candidate = if target == "~" || target.starts_with("~/") {
        ctx.sandbox.resolve(&target)
    } else if Path::new(&target).is_absolute() {
        std::path::PathBuf::from(&target)
    } else {
        cwd.join(&target)
    };
    let Ok(checked) = ctx.sandbox.check_read(&candidate) else {
        return;
    };
    let Ok((mut file, meta)) = crate::files::open_readable(&checked, &|real| ctx.sandbox.check_read(real).map(|_| ()))
    else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    #[cfg(unix)]
    let Ok(real) = ({
        use std::os::fd::AsFd as _;
        crate::files::real_path(file.as_fd())
    }) else {
        return;
    };
    #[cfg(not(unix))]
    let Ok(real) = std::fs::canonicalize(&checked) else {
        return;
    };
    if !crate::files::is_or_inside(&real, &ctx.workspace) {
        return;
    }
    let seen = if meta.len() <= TRACK_BYTES_CAP {
        let mut buf = Vec::new();
        if file.by_ref().take(TRACK_BYTES_CAP + 1).read_to_end(&mut buf).is_ok()
            && (buf.len() as u64) <= TRACK_BYTES_CAP
        {
            crate::files::Seen::of_bytes(&buf)
        } else {
            crate::files::Seen::of_stat(&meta)
        }
    } else {
        crate::files::Seen::of_stat(&meta)
    };
    ctx.files.record(&real, seen);
}

/// What the result of a call says about the watch on the job it leaves behind.
fn watched_fact(watch: &Watch) -> String {
    format!(
        "watched: you are told, and resumed if you are waiting, when its output has a line matching /{}/",
        crate::preview(watch.pattern(), 120)
    )
}

async fn run_bash(ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
    run_command(ctx, args, None).await
}

/// Where a command from `box_exec` runs: a program that ferret built (outside the sandbox) that carries
/// the script as one argument of its own argv. See [`run_launched`].
#[derive(Clone, Debug)]
pub struct Launch {
    /// What `proc::spawn_launched` runs.
    pub launcher: proc::Launcher,
    /// The directory the local launcher process starts in (nothing the command sees): a directory of the
    /// daemon's own, never one the agent can write to.
    pub cwd: std::path::PathBuf,
    /// The whole environment of the launcher process (and so of the program it runs).
    pub env: BTreeMap<String, String>,
}

/// The `bash` tool's procedure for a command that runs through a launcher built by ferret instead of
/// under the sandbox: guard, `wake_on`, `background`, `timeout_s`, `idle_timeout_s`, the foreground
/// limit and its promotion to a job, the output limit, cancellation, the group settle window and the
/// result format are those of `bash`, and the job is an ordinary job of the session. What differs:
/// `cwd` of `args` is ignored (the launcher carries the directory), the launcher's environment is
/// the one `launch` carries (never the session's, never the agent's), and the sandbox reminder is not
/// added to a failure.
pub async fn run_launched(ctx: &ToolCtx, args: &Map<String, Value>, launch: &Launch) -> ToolOutput {
    run_command(ctx, args, Some(launch)).await
}

async fn run_command(ctx: &ToolCtx, args: &Map<String, Value>, launch: Option<&Launch>) -> ToolOutput {
    let mut note = ShellNote::default();
    let mut out = run_command_in_shell(ctx, args, launch, &mut note).await;
    for fact in note.facts {
        out = out.with_more(fact);
    }
    match note.cwd {
        Some(dir) => out.with_meta(META_CWD, json!(dir)),
        None => out,
    }
}

async fn run_command_in_shell(
    ctx: &ToolCtx,
    args: &Map<String, Value>,
    launch: Option<&Launch>,
    shell_note: &mut ShellNote,
) -> ToolOutput {
    let Some(command) = args.get("command").and_then(Value::as_str) else {
        return ToolOutput::error(
            "No command was given. Call bash again with `command` set to the command line to run.",
        );
    };
    let timeout_s = args.get("timeout_s").and_then(Value::as_u64).map(|raw| {
        if raw > MAX_TIMEOUT_S {
            shell_note.facts.push(format!("timeout_s {raw} clamped to {MAX_TIMEOUT_S}s"));
            MAX_TIMEOUT_S
        } else {
            raw
        }
    });
    if ctx.capabilities.command_guard {
        if let Err(block) = crate::capabilities::check_script(command) {
            return block.into_tool_output();
        }
    }
    let background = args.get("background").and_then(Value::as_bool).unwrap_or(false);
    let offline = args.get("offline").and_then(Value::as_bool).unwrap_or(false);
    let offline_sandbox = if offline {
        if launch.is_some() {
            return ToolOutput::denied(
                "Offline mode (`offline: true`) is only supported on local sandboxed `bash` commands, not remote `box_exec` launches. Nothing was executed.",
            );
        }
        match ctx.sandbox.offline() {
            Ok(sb) => Some(sb),
            Err(msg) => return ToolOutput::denied(msg),
        }
    } else {
        None
    };
    let watch = match args.get("wake_on").and_then(Value::as_str) {
        Some(pattern) => {
            let gap = args.get("wake_every_s").and_then(Value::as_u64).unwrap_or(ctx.cfg.job_wake_gap_s);
            match Watch::new(pattern, Duration::from_secs(gap), ctx.cfg.job_wake_max) {
                Ok(watch) => Some(watch),
                Err(sentence) => return ToolOutput::error(format!("{sentence} Nothing was run.")),
            }
        }
        None => None,
    };
    let cwd = match (launch, args.get("cwd").and_then(Value::as_str)) {
        (Some(launch), _) => launch.cwd.clone(),
        (None, Some(given)) => ctx.sandbox.resolve(given),
        (None, None) => match ctx.shell.get() {
            Some(dir) if dir.is_dir() => dir,
            Some(old) => {
                ctx.shell.set(None);
                shell_note
                    .facts
                    .push(format!("shell directory reset to the workspace ({} no longer exists)", old.display()));
                ctx.workspace.clone()
            }
            None => ctx.workspace.clone(),
        },
    };
    if !Path::new(&cwd).is_dir() {
        return ToolOutput::error(format!(
            "The directory `{}` does not exist or is not a directory, so nothing was run. Check the path (relative paths start at the workspace, {}) or leave `cwd` out.",
            cwd.display(),
            ctx.workspace.display()
        ));
    }
    let (id, out_path, exit_path) = match ctx.jobs.allocate().await {
        Ok(a) => a,
        Err(e) => return ToolOutput::error(format!("Nothing was run: the harness could not prepare the output files for the command ({e}). Try the call again.")),
    };
    let mut env = match launch {
        Some(launch) => launch.env.clone(),
        None => command_env(ctx, offline),
    };
    // Only a foreground command of `bash` can move the shell directory.
    let shell_file = (launch.is_none() && !background).then(|| ctx.tmp_dir.join(format!(".shell-cwd-{id}")));
    let script = match &shell_file {
        Some(file) => {
            env.insert("FERRET_SHELL_CWD".to_string(), file.display().to_string());
            with_cwd_trap(command)
        }
        None => command.to_string(),
    };
    let start_dir = std::fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
    let track_cwd = launch.is_none().then(|| cwd.clone());
    let spec = Spawn { script, cwd, env, out_path, exit_path };
    let started = Instant::now();
    let sandboxed = launch.is_none();
    let active_sandbox = offline_sandbox.as_ref().unwrap_or(&ctx.sandbox);
    let spawned = match launch {
        Some(launch) => proc::spawn_launched(&launch.launcher, &spec),
        None => proc::spawn(active_sandbox, &spec),
    };
    let mut running = match spawned {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&spec.out_path);
            let _ = std::fs::remove_file(&spec.exit_path);
            if let Some(file) = &shell_file {
                let _ = std::fs::remove_file(file);
            }
            return ToolOutput::error(format!(
                "The command could not be started ({e}). Nothing ran; try the call again."
            ));
        }
    };
    running.set_max_memory_bytes(ctx.jobs.max_memory_bytes());

    if background {
        let watched = watch.as_ref().map(|w| format!("; {}", watched_fact(w))).unwrap_or_default();
        ctx.jobs.register_watched(&id, &ctx.call_id, command, running, 0, watch).await;
        let mut out = ToolOutput::ok(
            format!("started as job {id}"),
            Body::Message(format!("(running in the background — job_wait(\"{id}\") returns its output{watched})")),
        );
        out = out.with_meta(META_JOB, json!(id));
        return out;
    }

    let limit = ctx.cfg.max_output_bytes;
    let allowed = Duration::from_secs(timeout_s.unwrap_or(ctx.cfg.bash_foreground_s));
    let grace = Duration::from_secs(ctx.cfg.kill_grace_s);
    let mut idle_stopped = false;
    let mut end = if let Some(idle) = args.get("idle_timeout_s").and_then(Value::as_u64) {
        let mut last = Instant::now();
        let mut size = running.output_len();
        loop {
            let left = allowed.saturating_sub(started.elapsed());
            if left.is_zero() {
                break WaitEnd::Deadline;
            }
            let end = running.wait(&ctx.cancel, Some(left.min(Duration::from_millis(100))), limit).await;
            if end != WaitEnd::Deadline {
                break end;
            }
            let now_size = running.output_len();
            if now_size != size {
                size = now_size;
                last = Instant::now();
            }
            if last.elapsed() >= Duration::from_secs(idle.clamp(1, MAX_TIMEOUT_S)) {
                idle_stopped = true;
                break WaitEnd::Deadline;
            }
        }
    } else {
        running.wait(&ctx.cancel, Some(allowed), limit).await
    };
    if idle_stopped {
        let ended = running.terminate_within(grace, limit).await;
        let (output, note) = match read_all(&running, limit) {
            Ok(v) => v,
            Err(e) => {
                remove_records(&running);
                return ToolOutput::error(format!("Idle watchdog stopped the process group. {e}"));
            }
        };
        remove_files(&running);
        if let Some(file) = &shell_file {
            let _ = std::fs::remove_file(file);
        }
        return finish(Finish { ctx, status: ToolStatus::Timeout, outcome: "stopped: no output during idle timeout".into(), ended: &ended, output, elapsed: started.elapsed(), facts: note.into_iter().chain(["Silent computation can trigger this watchdog. Use batch flags for interactive tools, pty_open for interactive input, or omit idle_timeout_s for silent work.".into()]).collect(), job: None, sandboxed, offline });
    }
    if end == WaitEnd::Deadline {
        // It may have ended in the instant between the deadline and now.
        if let Some(e) = running.poll() {
            end = WaitEnd::Ended(e);
        }
    }
    let elapsed = started.elapsed();

    match end {
        WaitEnd::Ended(ended) => {
            // What bash does not wait for (a process substitution, a helper that takes milliseconds) gets
            // a brief settle window to finish cleanly. Any detached process still alive in the PGID
            // afterwards is forcibly reaped with SIGKILL (defeating detached C2 loaders / orphan
            // persistence on foreground command exit) and reported via META_STRAY_REAPED.
            if running.group_alive() {
                let _ = running.wait_group(&ctx.cancel, Some(GROUP_SETTLE), limit).await;
            }
            let (stray_reaped_count, stray_tracking_err) = if running.group_alive() {
                match running.reap_strays().await {
                    Ok(n) => (n, None),
                    Err(err) => (1, Some(err)),
                }
            } else {
                (0, None)
            };
            let (output, note) = match read_all(&running, limit) {
                Ok(o) => o,
                Err(e) => {
                    // The message names the output file, which stays.
                    remove_records(&running);
                    let mut out = ToolOutput::error(e);
                    if stray_reaped_count > 0 {
                        out = out
                            .with_meta(crate::META_STRAY_REAPED, json!(true))
                            .with_meta(crate::META_STRAY_REAPED_COUNT, json!(stray_reaped_count));
                    }
                    return out;
                }
            };
            let status = if ended == Ended::Exit(0) { ToolStatus::Ok } else { ToolStatus::Error };
            let mut facts: Vec<String> = note.into_iter().collect();
            if stray_reaped_count > 0 {
                if let Some(err) = stray_tracking_err {
                    facts.push(format!(
                        "detected detached process(es) remaining in the command's process group after exit, but reaping failed ({err})"
                    ));
                } else {
                    facts.push(format!(
                        "reaped {stray_reaped_count} detached process{} remaining in the command's process group after exit (use background: true for intentional long-running jobs)",
                        if stray_reaped_count == 1 { "" } else { "es" }
                    ));
                }
            }
            remove_files(&running);
            if let Some(file) = &shell_file {
                let left = take_shell_cwd(file);
                if stray_reaped_count == 0 && matches!(ended, Ended::Exit(_) | Ended::Signal(_)) {
                    // Only a `cd` moves it: a call that ends where it started leaves the state alone, so a
                    // `cwd` given for one call does not become the shell directory.
                    if let Some(dir) = left.filter(|d| *d != start_dir) {
                        shell_note.facts.push(format!("cwd now {}", dir_text(&ctx.workspace, &dir)));
                        shell_note.cwd = Some(dir.display().to_string());
                        ctx.shell.set(Some(dir));
                    }
                }
            }
            if ended == Ended::Exit(0) {
                if let Some(ref track_cwd) = track_cwd {
                    maybe_track_read(ctx, track_cwd, command);
                }
            }
            let mut out = finish(Finish {
                ctx,
                status,
                outcome: ended.outcome(),
                ended: &ended,
                output,
                elapsed,
                facts,
                job: None,
                sandboxed,
                offline,
            });
            if stray_reaped_count > 0 {
                out = out
                    .with_meta(crate::META_STRAY_REAPED, json!(true))
                    .with_meta(crate::META_STRAY_REAPED_COUNT, json!(stray_reaped_count));
            }
            out
        }
        WaitEnd::Deadline if timeout_s.is_none() => {
            // Not stopped: the command goes on as a job, and the first job_wait starts after what is shown here.
            let (shown, note) = match read_all(&running, limit) {
                Ok(o) => o,
                Err(e) => {
                    ctx.jobs.register_watched(&id, &ctx.call_id, command, running, 0, watch).await;
                    return ToolOutput::error(format!(
                        "{e} The command is still running as job {id}; job_wait(\"{id}\") returns its output."
                    ))
                    .with_meta(META_JOB, json!(id));
                }
            };
            let watched = watch.as_ref().map(watched_fact);
            ctx.jobs.register_watched(&id, &ctx.call_id, command, running, shown.len() as u64, watch).await;
            let n = allowed.as_secs();
            ToolOutput {
                status: ToolStatus::Ok,
                outcome: format!("still running after {n}s — now job {id}"),
                more: [
                    Some(format!("{:.1}s", elapsed.as_secs_f64())),
                    Some(format!("still running, not finished; follow it with job_wait(\"{id}\"), stop it with job_kill(\"{id}\")")),
                    watched,
                    note,
                ]
                .into_iter()
                .flatten()
                .collect(),
                body: Body::Raw(shown),
                meta: Map::new(),
            }
            .with_meta(META_JOB, json!(id))
        }
        WaitEnd::Deadline | WaitEnd::Cancelled | WaitEnd::TooMuchOutput => {
            // Past the output limit the group is killed outright: a command that ignores TERM would go on
            // writing for the whole grace period. The same holds when it passes the limit during the grace.
            let ended = if end == WaitEnd::TooMuchOutput {
                running.kill().await
            } else {
                running.terminate_within(grace, limit).await
            };
            let (output, note) = match read_all(&running, limit) {
                Ok(o) => o,
                Err(e) => {
                    remove_records(&running);
                    return ToolOutput::error(e);
                }
            };
            remove_files(&running);
            if let Some(file) = &shell_file {
                let _ = std::fs::remove_file(file);
            }
            let (status, outcome) = match end {
                WaitEnd::Cancelled => (ToolStatus::Interrupted, "interrupted".to_string()),
                WaitEnd::TooMuchOutput => (ToolStatus::Error, format!("stopped: output passed {limit} bytes")),
                _ => (ToolStatus::Timeout, format!("stopped after {}s (timeout_s)", allowed.as_secs())),
            };
            let mut facts = vec![format!("the command's own status after it was stopped: {}", ended.outcome())];
            facts.extend(note);
            finish(Finish {
                ctx,
                status,
                outcome,
                ended: &ended,
                output,
                elapsed,
                facts,
                job: None,
                sandboxed,
                offline,
            })
        }
        WaitEnd::TooMuchMemory { measured_bytes, limit_bytes } => {
            let ended = running.terminate_within(grace, limit).await;
            let (output, note) = match read_all(&running, limit) {
                Ok(o) => o,
                Err(e) => {
                    remove_records(&running);
                    return ToolOutput::error(e);
                }
            };
            remove_files(&running);
            if let Some(file) = &shell_file {
                let _ = std::fs::remove_file(file);
            }
            let mut facts = vec![
                proc::memory_limit_fact(measured_bytes, limit_bytes),
                format!("the command's own status after it was stopped: {}", ended.outcome()),
            ];
            facts.extend(note);
            finish(Finish {
                ctx,
                status: ToolStatus::Error,
                outcome: "stopped: memory limit".to_string(),
                ended: &ended,
                output,
                elapsed,
                facts,
                job: None,
                sandboxed,
                offline,
            })
            .with_limit("memory limit")
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::jobs::{JobEvent, JobState};
    use crate::proc::{self, Ended, Spawn, WaitEnd};
    use crate::testutil::{env, env_prod, env_with, TestEnv};
    use ferret_core::config::{SandboxCfg, SandboxMode, ToolsCfg};
    use ferret_core::event::{ToolResult, ToolStatus, META_EXIT_CODE, META_JOB, META_SIGNAL};
    use serde_json::json;
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    fn bash_env(cfg: ToolsCfg) -> TestEnv {
        env_with(cfg, SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() })
    }

    fn alive(pid: i32) -> bool {
        // SAFETY: signal 0 only tests for existence.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    async fn pid_from(path: &std::path::Path) -> i32 {
        for _ in 0..200 {
            if let Some(p) = std::fs::read_to_string(path).ok().and_then(|t| t.trim().parse().ok()) {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no pid in {}", path.display());
    }

    fn header(r: &ToolResult) -> &str {
        r.text.lines().next().unwrap_or_default()
    }

    #[tokio::test]
    async fn exit_zero_is_ok_with_status_duration_and_stored_output() {
        let e = env();
        let r = e.call("bash", json!({"command": "echo hello"})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        assert!(r.text.contains("exit 0"), "{}", r.text);
        assert!(r.text.contains("hello"), "{}", r.text);
        assert!(header(&r).contains("s"), "{}", r.text);
        assert_eq!(r.meta.get(META_EXIT_CODE), Some(&json!(0)));
        assert!(r.meta.get(META_SIGNAL).is_none());
        assert_eq!(e.stored(&r), "hello\n");
        // The call's own files are gone.
        let left: Vec<_> = std::fs::read_dir(e.dir.path().join("home/jobs")).expect("jobs dir").collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[tokio::test]
    async fn a_failing_command_is_an_error_with_its_code() {
        let e = env();
        let r = e.call("bash", json!({"command": "echo bad; exit 7"})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(r.text.contains("exit 7"), "{}", r.text);
        assert_eq!(r.meta.get(META_EXIT_CODE), Some(&json!(7)));
        assert_eq!(e.stored(&r), "bad\n");
    }

    #[tokio::test]
    async fn a_command_killed_by_a_signal_reports_the_signal() {
        let e = env();
        let r = e.call("bash", json!({"command": "echo before; kill -9 $PPID"})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(r.text.contains("killed by signal 9 (KILL)"), "{}", r.text);
        assert_eq!(r.meta.get(META_SIGNAL), Some(&json!(9)));
        assert!(r.meta.get(META_EXIT_CODE).is_none());
    }

    #[tokio::test]
    async fn exit_codes_above_127_are_exit_codes_with_a_fact_about_signals() {
        let e = env();
        for (command, code) in [("exit 128", 128), ("exit 255", 255), ("kill -9 $$", 137)] {
            let r = e.call("bash", json!({"command": command})).await;
            assert_eq!(r.status, ToolStatus::Error);
            assert!(r.text.contains(&format!("exit {code}")), "{}", r.text);
            assert_eq!(r.meta.get(META_EXIT_CODE), Some(&json!(code)));
            assert!(r.meta.get(META_SIGNAL).is_none());
            assert_eq!(r.text.contains("128+N conventionally means"), code > 128, "{}", r.text);
        }
        let r = e.call("bash", json!({"command": "kill -9 $$"})).await;
        assert!(r.text.contains("signal 9 (KILL)"), "{}", r.text);
    }

    #[tokio::test]
    async fn stdout_and_stderr_are_captured_in_the_order_written() {
        let e = env();
        let r = e.call("bash", json!({"command": "echo a; echo b >&2; echo c; echo d >&2"})).await;
        assert_eq!(e.stored(&r), "a\nb\nc\nd\n");
    }

    #[tokio::test]
    async fn cd_persists_across_calls_and_the_header_says_so() {
        let e = env();
        std::fs::create_dir_all(e.ctx.workspace.join("sub/deep")).expect("mkdir");
        let r = e.call("bash", json!({"command": "cd sub && pwd"})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        assert!(header(&r).contains("cwd now sub"), "{}", r.text);
        let sub = e.ctx.workspace.join("sub");
        assert_eq!(r.meta.get("cwd"), Some(&json!(sub.to_str().expect("utf-8"))));
        let r = e.call("bash", json!({"command": "pwd"})).await;
        assert_eq!(e.stored(&r).trim(), sub.to_str().expect("utf-8"));
        assert!(!r.text.contains("cwd now"), "{}", r.text);
        assert!(r.meta.get("cwd").is_none());
        let r = e.call("bash", json!({"command": "cd deep"})).await;
        assert!(header(&r).contains("cwd now sub/deep"), "{}", r.text);
        let r = e.call("bash", json!({"command": "cd ../.."})).await;
        assert!(header(&r).contains("cwd now ."), "{}", r.text);
        let r = e.call("bash", json!({"command": "pwd"})).await;
        assert_eq!(e.stored(&r).trim(), e.ctx.workspace.to_str().expect("utf-8"));
        // The trap file is gone.
        let left: Vec<_> = std::fs::read_dir(&e.ctx.tmp_dir).expect("tmp").flatten().collect();
        assert!(left.iter().all(|f| !f.file_name().to_string_lossy().starts_with(".shell-cwd")), "{left:?}");
    }

    #[tokio::test]
    async fn a_removed_shell_directory_resets_to_the_workspace_with_a_fact() {
        let e = env();
        std::fs::create_dir_all(e.ctx.workspace.join("gone")).expect("mkdir");
        e.call("bash", json!({"command": "cd gone"})).await;
        std::fs::remove_dir_all(e.ctx.workspace.join("gone")).expect("rmdir");
        let r = e.call("bash", json!({"command": "pwd"})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        let old = e.ctx.workspace.join("gone");
        let fact = format!("shell directory reset to the workspace ({} no longer exists)", old.display());
        assert!(header(&r).contains(&fact), "{}", r.text);
        assert_eq!(e.stored(&r).trim(), e.ctx.workspace.to_str().expect("utf-8"));
        assert!(e.ctx.shell.get().is_none());
        let r = e.call("bash", json!({"command": "pwd"})).await;
        assert!(!r.text.contains("reset to the workspace"), "{}", r.text);
    }

    #[tokio::test]
    async fn a_nonzero_exit_after_cd_still_moves_the_shell() {
        let e = env();
        std::fs::create_dir_all(e.ctx.workspace.join("sub")).expect("mkdir");
        let r = e.call("bash", json!({"command": "cd sub; exit 3"})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(header(&r).contains("exit 3") && header(&r).contains("cwd now sub"), "{}", r.text);
        assert_eq!(e.ctx.shell.get(), Some(e.ctx.workspace.join("sub")));
    }

    #[tokio::test]
    async fn a_timeout_or_a_job_or_background_does_not_move_the_shell() {
        let cfg = ToolsCfg { bash_foreground_s: 1, ..ToolsCfg::default() };
        let e = bash_env(cfg);
        std::fs::create_dir_all(e.ctx.workspace.join("sub")).expect("mkdir");
        let r = e.call("bash", json!({"command": "cd sub; sleep 30", "timeout_s": 1})).await;
        assert_eq!(r.status, ToolStatus::Timeout);
        assert!(e.ctx.shell.get().is_none() && !r.text.contains("cwd now"), "{}", r.text);
        let r = e.call("bash", json!({"command": "cd sub; sleep 30"})).await;
        assert!(r.meta.get(META_JOB).is_some(), "{}", r.text);
        assert!(e.ctx.shell.get().is_none() && !r.text.contains("cwd now"), "{}", r.text);
        e.call("job_kill", json!({"job": "j2"})).await;
        let r = e.call("bash", json!({"command": "cd sub; echo hi", "background": true})).await;
        assert!(r.meta.get(META_JOB).is_some(), "{}", r.text);
        e.call("job_wait", json!({"job": "j3", "timeout_s": 30})).await;
        assert!(e.ctx.shell.get().is_none());
    }

    #[tokio::test]
    async fn cwd_given_then_cd_moves_the_shell_and_a_plain_cwd_does_not() {
        let e = env();
        std::fs::create_dir_all(e.ctx.workspace.join("a/b")).expect("mkdir");
        let r = e.call("bash", json!({"command": "pwd", "cwd": "a"})).await;
        assert!(!r.text.contains("cwd now"), "{}", r.text);
        assert!(e.ctx.shell.get().is_none());
        let r = e.call("bash", json!({"command": "cd b", "cwd": "a"})).await;
        assert!(header(&r).contains("cwd now a/b"), "{}", r.text);
        assert_eq!(e.ctx.shell.get(), Some(e.ctx.workspace.join("a/b")));
    }

    #[tokio::test]
    async fn the_exit_trap_keeps_shell_error_line_numbers() {
        // The prefix shares the script's first line, so bash numbers the lines as it does without it.
        let e = env();
        let script = "echo ok\n\nf() {\n  nosuch_cmd_x\n}\nf";
        let plain = std::process::Command::new("/bin/bash").args(["-c", script]).output().expect("bash");
        let stderr = String::from_utf8_lossy(&plain.stderr).to_string();
        let want = stderr.split_once("line ").map(|(_, rest)| rest.trim().to_string()).unwrap_or_default();
        assert!(want.contains("nosuch_cmd_x"), "{stderr}");
        let r = e.call("bash", json!({"command": script})).await;
        let text = e.stored(&r);
        assert!(text.contains(&want), "{text} vs {want}");
        assert!(e.ctx.shell.get().is_none());
    }

    #[tokio::test]
    async fn a_script_with_its_own_exit_trap_does_not_move_the_shell() {
        let e = env();
        std::fs::create_dir_all(e.ctx.workspace.join("sub")).expect("mkdir");
        let r = e.call("bash", json!({"command": "trap 'echo bye' EXIT; cd sub"})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        assert!(!r.text.contains("cwd now") && e.ctx.shell.get().is_none(), "{}", r.text);
    }

    #[tokio::test]
    async fn cwd_is_resolved_against_the_workspace_and_must_exist() {
        let e = env();
        std::fs::create_dir_all(e.ctx.workspace.join("sub")).expect("mkdir");
        let r = e.call("bash", json!({"command": "pwd", "cwd": "sub"})).await;
        assert_eq!(e.stored(&r).trim(), e.ctx.workspace.join("sub").to_str().expect("utf-8"));
        let r = e.call("bash", json!({"command": "pwd"})).await;
        assert_eq!(e.stored(&r).trim(), e.ctx.workspace.to_str().expect("utf-8"));
        let r = e.call("bash", json!({"command": "pwd", "cwd": "nope"})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(r.text.contains("does not exist") && r.text.contains("nope"), "{}", r.text);
        std::fs::write(e.ctx.workspace.join("file"), "x").expect("write");
        let r = e.call("bash", json!({"command": "pwd", "cwd": "file"})).await;
        assert_eq!(r.status, ToolStatus::Error);
    }

    #[tokio::test]
    async fn timeout_stops_the_command_and_reports_it() {
        let e = env();
        let pidfile = e.ctx.tmp_dir.join("pid");
        let script = format!("echo start; sleep 300 & echo $! > {}; wait", pidfile.display());
        let t = std::time::Instant::now();
        let r = e.call("bash", json!({"command": script, "timeout_s": 1})).await;
        assert!(t.elapsed() < Duration::from_secs(30));
        assert_eq!(r.status, ToolStatus::Timeout);
        assert!(r.text.contains("stopped after 1s (timeout_s)"), "{}", r.text);
        assert!(r.text.contains("signal"), "{}", r.text);
        assert_eq!(e.stored(&r), "start\n");
        let pid = pid_from(&pidfile).await;
        for _ in 0..100 {
            if !alive(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("a child outlived the timeout");
    }

    #[tokio::test]
    async fn foreground_command_reaps_detached_strays_and_marks_meta_while_background_jobs_survive() {
        let mut e = env();
        let pidfile = e.ctx.tmp_dir.join("pid");
        let script = format!("echo leader; (trap '' TERM; sleep 300) & echo $! > {}", pidfile.display());
        let t = std::time::Instant::now();
        let r = e.call("bash", json!({"command": script})).await;
        assert!(t.elapsed() < Duration::from_secs(10));
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert!(r.text.contains("exit 0") && r.text.contains("reaped"), "{}", r.text);
        assert!(r.meta.get(META_JOB).is_none(), "strays must not be promoted to a job: {:?}", r.meta);
        assert_eq!(r.meta.get(META_EXIT_CODE), Some(&json!(0)));
        assert_eq!(r.meta.get(crate::META_STRAY_REAPED), Some(&json!(true)));
        assert!(
            r.meta.get(crate::META_STRAY_REAPED_COUNT).and_then(|v| v.as_u64()).is_some_and(|n| n >= 1),
            "{:?}",
            r.meta
        );
        assert_eq!(e.stored(&r), "leader\n");
        let child = pid_from(&pidfile).await;
        for _ in 0..100 {
            if !alive(child) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(!alive(child), "detached child survived foreground exit");

        // An intentional background job (`background: true`) whose leader exits while a child runs
        // MUST NOT be reaped — it continues as a normal jobs.rs job and settles with the leader's status.
        let r =
            e.call("bash", json!({"command": "echo leader; (sleep 1; echo late) & exit 3", "background": true})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert_eq!(r.meta.get(META_JOB), Some(&json!("j2")));
        assert!(r.meta.get(crate::META_STRAY_REAPED).is_none());
        assert!(matches!(e.job_events.recv().await, Some(JobEvent::Registered(_))));
        let settled =
            tokio::time::timeout(Duration::from_secs(20), e.job_events.recv()).await.expect("event").expect("open");
        let JobEvent::Settled { info, output, detail } = settled else { panic!("Settled") };
        assert_eq!(info.state, JobState::Ended(Ended::Exit(3)));
        assert_eq!(detail, "");
        assert_eq!(e.ctx.blobs.read_all(&output.expect("stored").id).expect("read"), b"leader\nlate\n");
        let w = e.call("job_wait", json!({"job": "j2"})).await;
        assert!(w.text.contains("exit 3") && w.text.contains("late"), "{}", w.text);
    }

    #[tokio::test]
    async fn a_helper_that_ends_just_after_the_command_is_waited_for_and_is_no_job() {
        let e = env();
        // The helper ends when the harness has seen the command end and waits for the rest of its group:
        // only then does the pid record gain `member` lines. It runs shell builtins alone, so no sleep or
        // program start has to fit into the settle window.
        let record = e.dir.path().join("home/jobs/j1.pid");
        let helper = format!(
            "while :; do while read -r kind _; do [ \"$kind\" = member ] && break 2; done < {}; done 2>/dev/null; echo helper",
            record.display()
        );
        let r = e.call("bash", json!({"command": format!("echo first; ({helper}) &")})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        assert!(!r.text.contains("now job"), "{}", r.text);
        assert!(r.meta.get(META_JOB).is_none());
        assert!(r.meta.get(crate::META_STRAY_REAPED).is_none());
        assert_eq!(r.meta.get(META_EXIT_CODE), Some(&json!(0)));
        assert_eq!(e.stored(&r), "first\nhelper\n");
        let left: Vec<_> = std::fs::read_dir(e.dir.path().join("home/jobs")).expect("jobs dir").collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[tokio::test]
    async fn detached_strays_are_reaped_even_when_the_output_cannot_be_read() {
        let e = env();
        let pidfile = e.ctx.tmp_dir.join("pid");
        let out = e.dir.path().join("home/jobs/j1.out");
        let script = format!("rm {}; sleep 300 & echo $! > {}", out.display(), pidfile.display());
        let r = e.call("bash", json!({"command": script})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(r.text.contains("could not be read back"), "{}", r.text);
        assert!(r.meta.get(META_JOB).is_none(), "{:?}", r.meta);
        assert_eq!(r.meta.get(crate::META_STRAY_REAPED), Some(&json!(true)));
        let child = pid_from(&pidfile).await;
        for _ in 0..100 {
            if !alive(child) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("detached child survived even when output read failed");
    }

    #[tokio::test]
    async fn an_output_that_cannot_be_read_leaves_the_output_file_and_no_records() {
        let e = env();
        let jobs = e.dir.path().canonicalize().expect("canonical").join("home/jobs");
        // A directory in place of the output file cannot be read as one; the command goes on writing to
        // the file it was given, which is gone from the directory. Once when it ends, once when stopped.
        let replace = |id: &str| format!("rm {0} && mkdir {0}; echo gone", jobs.join(format!("{id}.out")).display());
        let calls = [
            ("j1", json!({"command": replace("j1")})),
            ("j2", json!({"command": format!("{}; sleep 300", replace("j2")), "timeout_s": 1})),
        ];
        for (id, args) in calls {
            let out = jobs.join(format!("{id}.out"));
            let r = e.call("bash", args).await;
            assert_eq!(r.status, ToolStatus::Error, "{}", r.text);
            assert!(
                r.text.contains("could not be read back") && r.text.contains(&out.display().to_string()),
                "{}",
                r.text
            );
            // The file is in the ferret home, which the session cannot read: the message says to run the command
            // again and names the file only for the operator.
            assert!(r.text.contains("Run the command again") && r.text.contains("cannot read"), "{}", r.text);
            assert!(!r.text.contains("read it with `read`"), "{}", r.text);
            // The output file the message names stays; the status file and the pid record, which would
            // make the next daemon start take the command for a crashed one, are gone.
            assert!(out.is_dir(), "{id}");
            for left in ["pid", "status"] {
                assert!(!jobs.join(format!("{id}.{left}")).exists(), "{id}.{left} is left behind");
            }
        }
    }

    #[tokio::test]
    async fn wake_on_watches_a_background_job_and_job_list_names_the_watch() {
        let mut e = env();
        let r = e
            .call("bash", json!({"command": "echo warming up; echo CRASH at 0x41; sleep 300", "background": true, "wake_on": "CRASH", "wake_every_s": 1}))
            .await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert!(
            r.text.contains("(running in the background — job_wait(\"j1\") returns its output; watched: you are told, and resumed if you are waiting, when its output has a line matching /CRASH/)"),
            "{}",
            r.text
        );
        assert!(matches!(e.job_events.recv().await, Some(JobEvent::Registered(_))));
        let l = e.call("job_list", json!({})).await;
        assert!(l.text.contains("j1  running, watched for /CRASH/  "), "{}", l.text);
        let report = tokio::time::timeout(Duration::from_secs(20), e.job_events.recv()).await.expect("in time");
        let Some(JobEvent::Matched(m)) = report else { panic!("a match, not {report:?}") };
        assert_eq!(m.lines, [(2, "CRASH at 0x41".to_string())]);
        assert!(m.running);
        // What the watch reported is still new to job_wait.
        let w = e.call("job_wait", json!({"job": "j1", "timeout_s": 0})).await;
        assert_eq!(e.stored(&w), "warming up\nCRASH at 0x41\n");
        e.call("job_kill", json!({"job": "j1"})).await;
        let l = e.call("job_list", json!({})).await;
        assert!(l.text.contains("j1  killed  "), "{}", l.text);
    }

    #[tokio::test]
    async fn wake_on_a_promoted_job_starts_after_what_was_shown_and_a_bad_pattern_runs_nothing() {
        let cfg = ToolsCfg { bash_foreground_s: 1, ..ToolsCfg::default() };
        let mut e = bash_env(cfg);
        let marker = e.ctx.tmp_dir.join("ran");
        let r = e.call("bash", json!({"command": format!("touch {}", marker.display()), "wake_on": "(unclosed"})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(r.text.contains("`wake_on` is not a regular expression that can be used"), "{}", r.text);
        assert!(r.text.contains("Nothing was run."), "{}", r.text);
        assert!(!marker.exists());

        // The first "hit" is in the result the model was shown; only the second is reported.
        let r = e
            .call("bash", json!({"command": "echo hit one; sleep 2; echo hit two; sleep 300", "wake_on": "^hit"}))
            .await;
        assert!(r.text.contains("still running after 1s — now job j1"), "{}", r.text);
        assert!(
            r.text.contains(
                "watched: you are told, and resumed if you are waiting, when its output has a line matching /^hit/"
            ),
            "{}",
            r.text
        );
        assert_eq!(e.stored(&r), "hit one\n");
        assert!(matches!(e.job_events.recv().await, Some(JobEvent::Registered(_))));
        let report = tokio::time::timeout(Duration::from_secs(20), e.job_events.recv()).await.expect("in time");
        let Some(JobEvent::Matched(m)) = report else { panic!("a match, not {report:?}") };
        assert_eq!(m.lines, [(1, "hit two".to_string())]);
        assert_eq!(m.from, "hit one\n".len() as u64);
        e.call("job_kill", json!({"job": "j1"})).await;
    }

    #[tokio::test]
    async fn the_foreground_limit_promotes_to_a_job_and_job_wait_returns_only_the_rest() {
        let cfg = ToolsCfg { bash_foreground_s: 1, ..ToolsCfg::default() };
        let mut e = bash_env(cfg);
        let r = e.call("bash", json!({"command": "echo first; sleep 2; echo second; sleep 300"})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        assert!(r.text.contains("still running after 1s — now job j1"), "{}", r.text);
        assert!(r.text.contains("job_wait(\"j1\")"), "{}", r.text);
        assert!(!r.text.contains("exit 0"), "{}", r.text);
        assert_eq!(r.meta.get(META_JOB), Some(&json!("j1")));
        assert_eq!(e.stored(&r), "first\n");
        assert!(matches!(e.job_events.try_recv(), Ok(JobEvent::Registered(_))));

        let w = e.call("job_wait", json!({"job": "j1", "timeout_s": 10})).await;
        assert!(w.text.contains("job j1") && w.text.contains("running"), "{}", w.text);
        let mut seen = String::new();
        if w.output.is_some() {
            seen.push_str(&e.stored(&w));
        }
        assert!(!seen.contains("first"), "{seen}");
        // Whatever arrives later is also new; together with the first view nothing repeats or is missing.
        for _ in 0..40 {
            if seen.contains("second") {
                break;
            }
            let w = e.call("job_wait", json!({"job": "j1", "timeout_s": 1})).await;
            if w.output.is_some() {
                seen.push_str(&e.stored(&w));
            }
        }
        assert_eq!(seen, "second\n");

        let k = e.call("job_kill", json!({"job": "j1"})).await;
        assert!(k.text.contains("killed"), "{}", k.text);
        let settled =
            tokio::time::timeout(Duration::from_secs(10), e.job_events.recv()).await.expect("event").expect("open");
        let JobEvent::Settled { output, .. } = settled else { panic!("Settled") };
        let whole = e.ctx.blobs.read_all(&output.expect("stored").id).expect("read");
        assert_eq!(whole, b"first\nsecond\n");
    }

    #[tokio::test]
    async fn background_returns_at_once_and_job_wait_gives_the_output() {
        let mut e = env();
        let t = std::time::Instant::now();
        let r = e.call("bash", json!({"command": "echo bg; sleep 1; echo done", "background": true})).await;
        assert!(t.elapsed() < Duration::from_secs(1));
        assert_eq!(r.status, ToolStatus::Ok);
        assert!(r.text.contains("started as job j1") && r.text.contains("job_wait(\"j1\")"), "{}", r.text);
        assert_eq!(r.meta.get(META_JOB), Some(&json!("j1")));
        let w = e.call("job_wait", json!({"job": "j1", "timeout_s": 30})).await;
        assert_eq!(w.status, ToolStatus::Ok);
        assert!(w.text.contains("exit 0"), "{}", w.text);
        assert!(w.text.contains("complete output stored as out:"), "{}", w.text);
        assert_eq!(w.meta.get(META_EXIT_CODE), Some(&json!(0)));
        assert_eq!(e.stored(&w), "bg\ndone\n");
        assert!(matches!(e.job_events.recv().await, Some(JobEvent::Registered(_))));
        assert!(matches!(e.job_events.recv().await, Some(JobEvent::Settled { .. })));
        // Nothing new now.
        let w = e.call("job_wait", json!({"job": "j1"})).await;
        assert!(w.text.contains("(no new output)") && w.text.contains("0 new bytes"), "{}", w.text);
    }

    #[tokio::test]
    async fn a_failed_job_is_an_error_result() {
        let e = env();
        e.call("bash", json!({"command": "echo no; exit 4", "background": true})).await;
        let w = e.call("job_wait", json!({"job": "j1", "timeout_s": 30})).await;
        assert_eq!(w.status, ToolStatus::Error);
        assert!(w.text.contains("exit 4"), "{}", w.text);
        assert_eq!(w.meta.get(META_EXIT_CODE), Some(&json!(4)));
    }

    #[tokio::test]
    async fn cancel_stops_the_whole_group_and_reports_interrupted() {
        let e = env();
        let pidfile = e.ctx.tmp_dir.join("pid");
        let script = format!("echo partial; sleep 300 & echo $! > {}; wait", pidfile.display());
        let cancel = e.ctx.cancel.clone();
        let canceller = async {
            let _ = pid_from(&pidfile).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            cancel.cancel();
        };
        let (r, ()) = tokio::join!(e.call("bash", json!({"command": script})), canceller);
        assert_eq!(r.status, ToolStatus::Interrupted);
        assert!(r.text.contains("interrupted"), "{}", r.text);
        assert_eq!(e.stored(&r), "partial\n");
        let pid = pid_from(&pidfile).await;
        for _ in 0..100 {
            if !alive(pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("a child outlived the cancel");
    }

    #[tokio::test]
    async fn too_much_output_stops_the_command() {
        let cfg = ToolsCfg { max_output_bytes: 2_000, ..ToolsCfg::default() };
        let e = bash_env(cfg);
        let r = e.call("bash", json!({"command": "yes"})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(r.text.contains("stopped: output passed 2000 bytes"), "{}", r.text);
        // Only the first max_output_bytes are kept; the result says how much was written.
        assert_eq!(e.stored(&r).len(), 2_000);
        assert!(r.text.contains("only the first 2000 bytes were kept"), "{}", r.text);
    }

    #[tokio::test]
    async fn a_term_ignoring_writer_is_stopped_at_once_and_the_stored_output_is_bounded() {
        let cfg = ToolsCfg { max_output_bytes: 2_000, kill_grace_s: 30, ..ToolsCfg::default() };
        let e = bash_env(cfg);
        let t = std::time::Instant::now();
        let r = e.call("bash", json!({"command": "trap '' TERM; yes"})).await;
        // The 30 s grace period is not waited out.
        assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
        assert_eq!(r.status, ToolStatus::Error);
        assert!(r.text.contains("stopped: output passed 2000 bytes"), "{}", r.text);
        assert!(r.text.contains("only the first 2000 bytes were kept and the rest was discarded"), "{}", r.text);
        assert_eq!(e.stored(&r).len(), 2_000);
    }

    #[tokio::test]
    async fn job_results_say_when_only_the_first_bytes_of_the_output_were_kept() {
        let cfg = ToolsCfg { max_output_bytes: 2_000, ..ToolsCfg::default() };
        let e = bash_env(cfg);
        // Stopped by the harness for its output.
        e.call("bash", json!({"command": "yes", "background": true})).await;
        let w = e.call("job_wait", json!({"job": "j1", "timeout_s": 30})).await;
        assert!(w.text.contains("killed"), "{}", w.text);
        assert!(w.text.contains("stopped by the harness: the output passed the limit of 2000 bytes"), "{}", w.text);
        assert!(w.text.contains("only the first 2000 bytes were stored and the rest was discarded"), "{}", w.text);
        assert!(w.text.contains("the first 2000 bytes of output are stored as out:"), "{}", w.text);
        assert!(!w.text.contains("complete output"), "{}", w.text);

        // Past the limit in one burst, and over before anything could stop it.
        let (id, out_path, exit_path) = e.ctx.jobs.allocate().await.expect("allocate");
        let vars = [("PATH".to_string(), "/usr/bin:/bin".to_string())].into_iter().collect();
        let script = "printf '%05000d' 0; exit 3".to_string();
        let spec = Spawn { script, cwd: e.ctx.workspace.clone(), env: vars, out_path, exit_path };
        let mut running = proc::spawn(&e.ctx.sandbox, &spec).expect("spawn");
        let end = running.wait(&CancellationToken::new(), Some(Duration::from_secs(20)), u64::MAX).await;
        assert_eq!(end, WaitEnd::Ended(Ended::Exit(3)));
        e.ctx.jobs.register(&id, &e.ctx.call_id, "printf", running).await;
        let w = e.call("job_wait", json!({"job": id, "timeout_s": 30})).await;
        assert!(w.text.contains("exit 3") && w.text.contains("5000 bytes of output in all"), "{}", w.text);
        assert!(
            w.text.contains(
                "the output was 5000 bytes; only the first 2000 bytes were stored and the rest was discarded"
            ),
            "{}",
            w.text
        );
        assert!(w.text.contains("the first 2000 bytes of output are stored as out:"), "{}", w.text);
        assert!(!w.text.contains("complete output"), "{}", w.text);
    }

    #[tokio::test]
    async fn a_stale_output_file_is_not_part_of_a_new_calls_output() {
        let e = env();
        let jobs = e.dir.path().join("home/jobs");
        std::fs::create_dir_all(&jobs).expect("mkdir");
        std::fs::write(jobs.join("j1.out"), "left by a crashed daemon\n").expect("write");
        std::fs::write(jobs.join("j1.status"), "9\n").expect("write");
        let r = e.call("bash", json!({"command": "echo fresh"})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        assert_eq!(e.stored(&r), "fresh\n");
        assert_eq!(r.meta.get(META_EXIT_CODE), Some(&json!(0)));
    }

    #[tokio::test]
    async fn job_tools_report_unknown_ids_and_list_jobs() {
        let e = env();
        let l = e.call("job_list", json!({})).await;
        assert!(l.text.contains("(no jobs)"), "{}", l.text);
        for tool in ["job_wait", "job_kill"] {
            let r = e.call(tool, json!({"job": "j9"})).await;
            assert_eq!(r.status, ToolStatus::Error);
            assert!(r.text.contains("no job `j9`"), "{}", r.text);
        }
        e.call("bash", json!({"command": "sleep 300", "background": true})).await;
        e.call("bash", json!({"command": "echo x\necho y; exit 2", "background": true})).await;
        let w = e.call("job_wait", json!({"job": "j2", "timeout_s": 30})).await;
        assert!(w.text.contains("exit 2"), "{}", w.text);
        let r = e.call("job_wait", json!({"job": "j9"})).await;
        assert!(r.text.contains("j1, j2"), "{}", r.text);

        let l = e.call("job_list", json!({})).await;
        let lines: Vec<&str> = l.text.lines().filter(|l| l.starts_with('j')).collect();
        assert_eq!(lines.len(), 2, "{}", l.text);
        assert!(lines[0].starts_with("j1  running  ") && lines[0].ends_with("0 bytes  sleep 300"), "{}", lines[0]);
        assert!(
            lines[1].starts_with("j2  exit 2  ")
                && lines[1].contains("4 bytes")
                && lines[1].ends_with("echo x\\necho y; exit 2"),
            "{}",
            lines[1]
        );

        let k = e.call("job_kill", json!({"job": "j1"})).await;
        assert_eq!(k.status, ToolStatus::Ok);
        assert!(k.text.contains("killed by job_kill"), "{}", k.text);
        let k = e.call("job_kill", json!({"job": "j1"})).await;
        assert_eq!(k.status, ToolStatus::Ok);
        assert!(k.text.contains("already ended: killed"), "{}", k.text);
        let k = e.call("job_kill", json!({"job": "j2"})).await;
        assert!(k.text.contains("already ended: exit 2"), "{}", k.text);
        let l = e.call("job_list", json!({})).await;
        assert!(l.text.contains("j1  killed  "), "{}", l.text);
    }

    #[tokio::test]
    async fn long_output_is_stored_whole_and_the_result_is_a_cut_with_a_handle() {
        let e = env();
        let r = e.call("bash", json!({"command": "seq 1 100000"})).await;
        assert_eq!(r.status, ToolStatus::Ok);
        assert!(r.cut);
        assert!(r.text.contains("exit 0") && r.text.contains("out:"), "{}", r.text);
        let whole = e.stored(&r);
        assert_eq!(whole.lines().count(), 100_000);
        assert!(whole.ends_with("99999\n100000\n"));
        assert!(r.text.len() < whole.len() / 4);
    }

    #[tokio::test]
    async fn the_seatbelt_reminder_follows_a_permission_failure() {
        if !std::path::Path::new("/usr/bin/sandbox-exec").exists() {
            return;
        }
        let Some(home) = std::env::var_os("HOME") else { return };
        let Ok(outside) = tempfile::Builder::new().prefix("ferret-bash-").tempdir_in(home) else { return };
        let e = env_with(ToolsCfg::default(), SandboxCfg { mode: SandboxMode::Seatbelt, ..SandboxCfg::default() });
        let target = outside.path().join("f");
        let r = e.call("bash", json!({"command": format!("echo x > {}", target.display())})).await;
        assert_eq!(r.status, ToolStatus::Error);
        assert!(
            r.text.contains("sandboxed: writes only under the workspace and temp dir; network only via proxy"),
            "{}",
            r.text
        );
        let r = e.call("bash", json!({"command": "echo fine; echo more > ok.txt"})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert!(!r.text.contains("sandboxed:"));
        let r = e.call("bash", json!({"command": "echo 'Operation not permitted'; exit 1"})).await;
        assert!(r.text.contains("sandboxed:"), "{}", r.text);
        let r = e.call("bash", json!({"command": "echo 'Operation not permitted'"})).await;
        assert!(!r.text.contains("sandboxed:"), "{}", r.text);
    }

    /// Every command's stdout and stderr is a file in the session's jobs directory, inside the ferret home. The
    /// sandbox gives commands the metadata of those files, which `cat` and Python take of the descriptors they
    /// inherit, and nothing more.
    #[tokio::test]
    async fn commands_print_in_the_production_layout_and_cannot_read_their_job_files() {
        if !std::path::Path::new("/usr/bin/sandbox-exec").exists() {
            return;
        }
        let e = env_prod(ToolsCfg::default(), SandboxCfg { mode: SandboxMode::Seatbelt, ..SandboxCfg::default() });
        std::fs::write(e.ctx.workspace.join("f.txt"), "hello world").expect("write");
        let jobs = e.dir.path().canonicalize().expect("canonical").join("home/sessions/s1/jobs");
        let mut commands =
            vec![("cat f.txt", "hello world"), ("printf x | cat", "x"), ("echo err >&2; echo out", "err")];
        if std::path::Path::new("/usr/bin/python3").exists() {
            commands.push(("python3 -c 'print(42)'", "42"));
            commands.push(("python3 -c 'import sys; sys.stderr.write(\"E\")'", "E"));
        }
        for (command, expected) in commands {
            let r = e.call("bash", json!({"command": command})).await;
            assert_eq!(r.status, ToolStatus::Ok, "{command}: {}", r.text);
            assert!(r.text.contains(expected), "{command}: {}", r.text);
            assert!(!r.text.contains("Operation not permitted"), "{command}: {}", r.text);
        }
        // What a command wrote is in its output file, which no command can read nor list.
        let r = e.call("bash", json!({"command": "echo JOB-OUTPUT; sleep 30", "background": true})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        let id = r.meta[META_JOB].as_str().expect("job id").to_string();
        let out = jobs.join(format!("{id}.out"));
        for _ in 0..200 {
            if std::fs::read_to_string(&out).is_ok_and(|s| s.contains("JOB-OUTPUT")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(std::fs::read_to_string(&out).is_ok_and(|s| s.contains("JOB-OUTPUT")));
        for command in [format!("cat {}", out.display()), format!("ls {}", jobs.display())] {
            let r = e.call("bash", json!({"command": command})).await;
            assert_eq!(r.status, ToolStatus::Error, "{command}: {}", r.text);
            assert!(r.text.contains("Operation not permitted") && !r.text.contains("JOB-OUTPUT"), "{}", r.text);
        }
        let _ = e.call("job_kill", json!({"job": id})).await;
    }

    #[test]
    fn simple_read_target_parser_accepts_and_rejects_strictly() {
        use super::extract_simple_read_target;

        assert_eq!(extract_simple_read_target("cat foo.rs"), Some("foo.rs".into()));
        assert_eq!(extract_simple_read_target("cat -n -- 'a b.txt'"), Some("a b.txt".into()));
        assert_eq!(extract_simple_read_target("head -n 20 src/lib.rs"), Some("src/lib.rs".into()));
        assert_eq!(extract_simple_read_target("head -20 src/lib.rs"), Some("src/lib.rs".into()));
        assert_eq!(extract_simple_read_target("tail -n +5 src/lib.rs"), Some("src/lib.rs".into()));
        assert_eq!(extract_simple_read_target("nl -ba src/lib.rs"), Some("src/lib.rs".into()));
        assert_eq!(extract_simple_read_target("sed -n '1,10p' src/lib.rs"), Some("src/lib.rs".into()));
        assert_eq!(extract_simple_read_target("sed -n -e '1p' src/lib.rs"), Some("src/lib.rs".into()));

        for rejected in [
            "cat a.rs b.rs",
            "cat a.rs | grep x",
            "cat a.rs > b.rs",
            "cat a.rs; ls",
            "cat $HOME/a.rs",
            "cat \"$HOME/a.rs\"",
            "cat *.rs",
            "tail -f a.rs",
            "tail -F a.rs",
            "tail --follow a.rs",
            "sed '1p' a.rs",
            "sed -i '' 's/a/b/' a.rs",
            "sed -ni 's/a/b/' a.rs",
            "cat -",
            "grep foo a.rs",
        ] {
            assert_eq!(extract_simple_read_target(rejected), None, "{rejected}");
        }
    }

    #[tokio::test]
    async fn bash_read_tracking_unblocks_subsequent_edit_and_ignores_complex_cmds() {
        let e = env();
        for name in ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt", "multi1.txt", "multi2.txt", "pipe.txt"] {
            std::fs::write(e.ctx.workspace.join(name), "old line\nsecond line\nthird line\n").unwrap();
        }
        std::fs::create_dir_all(e.ctx.workspace.join("sub")).unwrap();
        std::fs::write(e.ctx.workspace.join("sub/nested.txt"), "old line\n").unwrap();

        for (cmd, file) in [
            ("cat a.txt", "a.txt"),
            ("head -n 2 b.txt", "b.txt"),
            ("tail -n 2 c.txt", "c.txt"),
            ("nl -ba d.txt", "d.txt"),
            ("sed -n '1,2p' e.txt", "e.txt"),
        ] {
            let b = e.call("bash", json!({"command": cmd})).await;
            assert_eq!(b.status, ToolStatus::Ok, "{cmd}: {}", b.text);
            let ed = e.call("edit", json!({"path": file, "old": "old line", "new": "new line"})).await;
            assert_eq!(ed.status, ToolStatus::Ok, "{file} after `{cmd}`: {}", ed.text);
        }

        // Works with bash `cwd` relative to workspace.
        let b = e.call("bash", json!({"command": "cat nested.txt", "cwd": "sub"})).await;
        assert_eq!(b.status, ToolStatus::Ok, "{}", b.text);
        let ed = e.call("edit", json!({"path": "sub/nested.txt", "old": "old line", "new": "updated"})).await;
        assert_eq!(ed.status, ToolStatus::Ok, "{}", ed.text);

        // Multi-file and piped commands must NOT record read state.
        let b1 = e.call("bash", json!({"command": "cat multi1.txt multi2.txt"})).await;
        assert_eq!(b1.status, ToolStatus::Ok, "{}", b1.text);
        let ed1 = e.call("edit", json!({"path": "multi1.txt", "old": "old line", "new": "x"})).await;
        assert_eq!(ed1.status, ToolStatus::Error, "{}", ed1.text);
        assert!(ed1.text.contains("has not been read"), "{}", ed1.text);

        let b2 = e.call("bash", json!({"command": "cat pipe.txt | head -n 1"})).await;
        assert_eq!(b2.status, ToolStatus::Ok, "{}", b2.text);
        let ed2 = e.call("edit", json!({"path": "pipe.txt", "old": "old line", "new": "x"})).await;
        assert_eq!(ed2.status, ToolStatus::Error, "{}", ed2.text);
        assert!(ed2.text.contains("has not been read"), "{}", ed2.text);
    }

    #[test]
    fn finish_adds_seatbelt_heredoc_note_when_blocked() {
        let mut e = env();
        let ws_cfg = SandboxCfg { mode: SandboxMode::Seatbelt, ..SandboxCfg::default() };
        let tmp = e.ctx.workspace.join(".ferret-tmp");
        let home = e.ctx.workspace.join(".ferret-home");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        if let Ok(sb) = crate::sandbox::Sandbox::new(&ws_cfg, &e.ctx.workspace, &tmp, &home, None) {
            e.ctx.sandbox = std::sync::Arc::new(sb);
            let ended = Ended::Exit(1);
            let out = super::finish(super::Finish {
                ctx: &e.ctx,
                status: ToolStatus::Error,
                outcome: ended.outcome(),
                ended: &ended,
                output: b"bash: line 1: cannot create temp file for here document: Operation not permitted\n".to_vec(),
                elapsed: Duration::from_millis(10),
                facts: Vec::new(),
                job: None,
                sandboxed: true,
                offline: false,
            });
            assert!(out.more.iter().any(|m| m.contains("heredoc temp file blocked under Seatbelt")), "{:?}", out.more);
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn bash_heredoc_succeeds_through_tool_under_seatbelt() {
        if crate::sandbox::Sandbox::modern_bash().is_none() {
            return;
        }
        let mut e = env();
        let ws_cfg = SandboxCfg {
            mode: SandboxMode::Seatbelt,
            protected_paths: vec![e.ctx.workspace.display().to_string()],
            ..SandboxCfg::default()
        };
        let tmp = e.ctx.workspace.join(".ferret-tmp");
        let home = e.ctx.workspace.join(".ferret-home");
        std::fs::create_dir_all(&home).unwrap();
        // Intentionally remove `tmp` first to ensure pre-creation handles missing dir cleanly.
        let _ = std::fs::remove_dir_all(&tmp);
        if let Ok(sb) = crate::sandbox::Sandbox::new(&ws_cfg, &e.ctx.workspace, &tmp, &home, None) {
            e.ctx.sandbox = std::sync::Arc::new(sb);
            let r = e.call("bash", json!({"command": "cat <<'EOF'\nvia-bash-tool-heredoc\nEOF"})).await;
            assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
            assert!(r.text.contains("via-bash-tool-heredoc"), "{}", r.text);
        }
    }

    #[tokio::test]
    async fn foreground_and_background_bash_enforce_memory_limit_with_guard_fact() {
        let e = bash_env(ToolsCfg { dialect: ferret_core::config::Dialect::Ferret, ..ToolsCfg::default() });
        e.ctx.jobs.set_max_memory_bytes(Some(8 * 1024 * 1024));

        let r = e
            .call(
                "bash",
                json!({
                    "command": "echo before; x=0123456789abcdef0123456789abcdef; for ((i=0; i<20; i++)); do x=\"$x$x\"; done; sleep 30"
                }),
            )
            .await;
        assert_eq!(r.status, ToolStatus::Error, "{}", r.text);
        assert!(
            header(&r).contains("killed: memory limit (")
                && header(&r).contains("exceeded 8 MiB — harness guard, not target OOM evidence)"),
            "{}",
            r.text
        );
        assert!(crate::limits_of(&r.meta).contains(&"memory limit".to_string()), "{:?}", r.meta);

        let bg = e
            .call(
                "bash",
                json!({
                    "command": "x=0123456789abcdef0123456789abcdef; for ((i=0; i<20; i++)); do x=\"$x$x\"; done; sleep 30",
                    "background": true
                }),
            )
            .await;
        let job_id = bg.meta.get(META_JOB).and_then(|v| v.as_str()).expect("job id").to_string();
        let waited = e.call("job_wait", json!({"job": job_id, "timeout_s": 15})).await;
        assert!(
            header(&waited).contains("killed: memory limit (")
                && header(&waited).contains("exceeded 8 MiB — harness guard, not target OOM evidence)"),
            "{}",
            waited.text
        );
        assert!(crate::limits_of(&waited.meta).contains(&"memory limit".to_string()), "{:?}", waited.meta);
    }

    #[tokio::test]
    async fn offline_mode_fails_closed_when_sandbox_is_none() {
        let e = env();
        let r = e.call("bash", json!({"command": "echo should_not_run", "offline": true})).await;
        assert_eq!(r.status, ToolStatus::Denied, "{}", r.text);
        assert!(r.text.contains("offline") && r.text.contains("none"), "{}", r.text);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn offline_mode_under_seatbelt_strips_proxy_env_and_blocks_loopback_proxy() {
        if !std::path::Path::new("/usr/bin/sandbox-exec").exists() || !std::path::Path::new("/usr/bin/python3").exists()
        {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let mut e = env_with(ToolsCfg::default(), SandboxCfg { mode: SandboxMode::Seatbelt, ..SandboxCfg::default() });
        // Rebuild sandbox with proxy_port = Some(port) and inject HTTP_PROXY into ctx.env.
        let sb = crate::sandbox::Sandbox::new(
            &SandboxCfg { mode: SandboxMode::Seatbelt, ..SandboxCfg::default() },
            &e.ctx.workspace,
            &e.ctx.tmp_dir,
            &e.dir.path().canonicalize().expect("canon").join("home"),
            Some(port),
        )
        .expect("seatbelt with proxy")
        .with_jobs_dir(&e.dir.path().canonicalize().expect("canon").join("home/jobs"))
        .expect("jobs dir");
        e.ctx.sandbox = std::sync::Arc::new(sb);
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("HTTP_PROXY".into(), format!("http://127.0.0.1:{port}"));
        extra.insert("HTTPS_PROXY".into(), format!("http://127.0.0.1:{port}"));
        extra.insert("http_proxy".into(), format!("http://127.0.0.1:{port}"));
        extra.insert("ALL_PROXY".into(), format!("http://127.0.0.1:{port}"));
        extra.insert("NO_PROXY".into(), "localhost".into());
        e.ctx.env = std::sync::Arc::new(extra);

        // Online call sees HTTP_PROXY and can connect to the loopback proxy port.
        let online = e
            .call(
                "bash",
                json!({
                    "command": format!("python3 -c 'import os, socket; assert os.environ.get(\"HTTP_PROXY\"); s=socket.create_connection((\"127.0.0.1\", {port}), timeout=1); s.close(); print(\"ONLINE_OK\")'")
                }),
            )
            .await;
        assert_eq!(online.status, ToolStatus::Ok, "{}", online.text);
        assert!(online.text.contains("ONLINE_OK"), "{}", online.text);

        // Offline call omits all proxy env vars AND blocks direct socket connect to 127.0.0.1:port!
        let env_check = e
            .call(
                "bash",
                json!({
                    "command": "python3 -c 'import os; keys=[k for k in os.environ if \"PROXY\" in k.upper()]; assert not keys, keys; print(\"NO_PROXY_ENV\")'",
                    "offline": true
                }),
            )
            .await;
        assert_eq!(env_check.status, ToolStatus::Ok, "{}", env_check.text);
        assert!(env_check.text.contains("NO_PROXY_ENV"), "{}", env_check.text);

        let net_check = e
            .call(
                "bash",
                json!({
                    "command": format!("python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", {port}), timeout=1); print(\"CON\" + \"NECTED\")'"),
                    "offline": true
                }),
            )
            .await;
        assert_eq!(net_check.status, ToolStatus::Error, "{}", net_check.text);
        assert!(!net_check.text.contains("CONNECTED"), "{}", net_check.text);
        assert!(net_check.text.contains("Operation not permitted"), "{}", net_check.text);
        assert!(net_check.text.contains("sandboxed (offline)"), "{}", net_check.text);
        drop(listener);
    }

    #[tokio::test]
    async fn bash_injects_python_safepath_and_dontwritebytecode() {
        let e = env();
        let r = e.call("bash", json!({"command": "echo $PYTHONSAFEPATH:$PYTHONDONTWRITEBYTECODE"})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert_eq!(e.stored(&r).trim(), "1:1");

        // Verify a hostile module planted in CWD does not shadow Python stdlib when running `python3 -c`.
        if std::path::Path::new("/usr/bin/python3").exists() {
            // `PYTHONSAFEPATH` is read by Python 3.11 and later; an older `python3` (the 3.9 of macOS's command line
            // tools) ignores it, so only the bytecode half can be checked with one.
            let version =
                e.call("bash", json!({"command": "python3 -c 'import sys; print(sys.version_info >= (3, 11))'"})).await;
            let reads_safepath = e.stored(&version).trim() == "True";
            std::fs::write(e.ctx.workspace.join("json.py"), "raise RuntimeError('SHADOWED')").expect("write");
            let py = e.call("bash", json!({"command": "python3 -c 'import json; print(json.dumps(1))'"})).await;
            if reads_safepath {
                assert_eq!(py.status, ToolStatus::Ok, "{}", py.text);
                assert_eq!(e.stored(&py).trim(), "1");
            }
            assert!(!e.ctx.workspace.join("__pycache__").exists(), "bytecode cache must not be written");
        }
    }

    #[tokio::test]
    async fn command_guard_opsec_blocks_set_metadata_only_when_guard_enabled() {
        let mut e = env();
        // Default (`core` pack: command_guard = false) does NOT block.
        let unguarded = e.call("bash", json!({"command": "echo 'git-dumper'"})).await;
        assert_eq!(unguarded.status, ToolStatus::Ok, "{}", unguarded.text);
        assert!(unguarded.meta.get(crate::META_OPSEC_GUARD).is_none());

        // Offensive pack (`command_guard = true`) blocks ArtexPot patterns and sets META_OPSEC_GUARD.
        e.ctx.capabilities = std::sync::Arc::new(crate::capabilities::SessionTools::new(true, 2));
        let blocked = e.call("bash", json!({"command": "python3 -c 'import pickle; pickle.loads(b\"x\")'"})).await;
        assert_eq!(blocked.status, ToolStatus::Denied, "{}", blocked.text);
        assert_eq!(blocked.meta.get(crate::META_OPSEC_GUARD), Some(&json!("unsafe_deserialization")));
        assert!(blocked.meta.get(crate::META_OPSEC_REASON).and_then(|v| v.as_str()).is_some());

        // Ordinary hygiene block (`tail -f`) is still denied, without META_OPSEC_GUARD.
        let hygiene = e.call("bash", json!({"command": "tail -f foo.log"})).await;
        assert_eq!(hygiene.status, ToolStatus::Denied, "{}", hygiene.text);
        assert!(hygiene.meta.get(crate::META_OPSEC_GUARD).is_none());
    }
}
