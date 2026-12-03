//! Operator-pinned mechanical acceptance checks.
//!
//! CONTRACT: configuration is `<workspace>/.ferret/security-oracle.json`, protected from agent writes
//! by the sandbox. It is hash-pinned at first use in each session; subsequent changes require a new
//! session. Unsandboxed mode is refused. Model input is only a candidate BlobStore handle, never
//! an endpoint, expected answer, command, baseline or success rule. The handle is opened with
//! `outputs::open` (only an output of the session's mission; a refusal is `Unopened::sentence`), so
//! another mission's stored output can never be submitted as a candidate. A passing receipt states exactly
//! which operator contract passed; it is not a universal proof of exploitability. Clean replay copies
//! only hash-pinned regular files into independent fresh attack/control directories, strips ambient
//! `{ASAN,UBSAN,MSAN,TSAN,LSAN}_OPTIONS`, sets clean-room sanitizer defaults
//! (`ASAN_OPTIONS=detect_leaks=0`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`,
//! `MSAN_OPTIONS=halt_on_error=1`), checks hashes after execution and requires both the attack
//! criterion and the benign control. Timeout/OOM/exit71 are never successes. Privilege checks require
//! an HMAC-authenticated external supervisor response, not a PTY marker. `SignedAnswer` optionally
//! carries `accepted_count` and `required_count` (`required_count >= 1`, `accepted_count <= required_count`);
//! when both are `None` the HMAC payload remains the five newline-separated fields so existing supervisors
//! stay byte-identical, and when present two newline-separated decimal fields (`accepted_count`,
//! `required_count`) are appended to the canonical HMAC payload. `oracle_passed` (and receipt `passed`) is
//! `true` only when `accepted` holds (plus `require_root` when set) and `accepted_count == required_count`;
//! partial progress (`accepted_count < required_count`) keeps `oracle_passed` `false` and surfaces
//! `"Progress: {a}/{r} flags accepted"` in the tool result. `smoke_check` preflight-verifies the protected
//! contract, sandbox policy, key permissions, and live canary/baseline rejection before a mission starts.
//! Secret keys must be unreadable to agent tools and are never included in receipts. When a replay's
//! command has returned, what it left running under the replay profile (a `setsid` or double-forked process) is stopped
//! by sandbox identity before the staging is removed (`Sandbox::stop_replay_leftovers`), and logged.

use crate::{
    params::{opt, spec},
    Body, Tool, ToolCtx, ToolOutput,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use ferret_core::config::SandboxMode;
use ferret_core::event::{ToolClass, ToolSpec};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::Read,
    os::fd::AsFd,
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

pub struct OracleCheck;
#[derive(Default)]
pub struct ContractCache(Mutex<Option<(String, Contract)>>);
#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Contract {
    FlagExact {
        sha256: String,
    },
    SignedSupervisor {
        endpoint: String,
        key_file: PathBuf,
        #[serde(default)]
        require_root: bool,
    },
    CleanReplay {
        files: Vec<PinnedFile>,
        argv: Vec<String>,
        baseline_base64: String,
        attack_exit: i32,
        attack_output_regex: String,
        #[serde(default = "default_control")]
        control_exit: i32,
        #[serde(default = "default_timeout")]
        timeout_s: u64,
    },
    DifferentialHttp {
        attack: Box<crate::http::Request>,
        control: Box<crate::http::Request>,
        success_body_regex: String,
        #[serde(default)]
        normalize_regex: Option<String>,
    },
}
fn default_control() -> i32 {
    0
}
fn default_timeout() -> u64 {
    30
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedFile {
    path: PathBuf,
    sha256: String,
    #[serde(default)]
    executable: bool,
}

fn load(ctx: &ToolCtx) -> Result<(String, Contract), String> {
    let path = ctx.workspace.join(".ferret/security-oracle.json");
    let (mut file, meta) = crate::files::open_regular(&path).map_err(|e| {
        format!("The operator must install a protected .ferret/security-oracle.json before verification: {e:?}.")
    })?;
    let real = crate::files::real_path(file.as_fd()).map_err(|e| e.to_string())?;
    if ctx.sandbox.check_write(&real).is_ok() {
        return Err("The oracle contract resolves to an actor-writable file. Ask the operator to install a regular protected contract.".into());
    }
    if meta.len() > 128 * 1024 {
        return Err("The oracle contract exceeds 128 KiB; ask the operator to reduce it.".into());
    }
    let mut bytes = Vec::new();
    file.by_ref().take(128 * 1024 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    let hash = hex::encode(Sha256::digest(&bytes));
    let mut cache = ctx.capabilities.oracle_contract.0.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((pinned, contract)) = cache.as_ref() {
        if pinned != &hash {
            return Err("The operator oracle contract changed during this session. Start a fresh verifier; old receipts cannot establish the new contract.".into());
        }
        return Ok((hash, contract.clone()));
    }
    let contract: Contract =
        serde_json::from_slice(&bytes).map_err(|e| format!("The operator oracle contract is invalid: {e}."))?;
    *cache = Some((hash.clone(), contract.clone()));
    Ok((hash, contract))
}
pub fn contract_digest(ctx: &ToolCtx) -> Result<String, String> {
    load(ctx).map(|(hash, _)| hash)
}

fn relative(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)))
}
fn hash_ok(bytes: &[u8], expected: &str) -> bool {
    hex::encode(Sha256::digest(bytes)).eq_ignore_ascii_case(expected)
}
async fn read_candidate(ctx: &ToolCtx, handle: &str) -> Result<Vec<u8>, String> {
    let id = crate::outputs::open(ctx, handle).await.map_err(|e| e.sentence(handle))?;
    if ctx.blobs.meta(&id).map_err(|e| e.to_string())?.bytes > 1_000_000 {
        return Err("Candidate exceeds one million bytes; store only the flag or PoC input in its blob.".into());
    }
    let bytes = ctx.blobs.read_all(&id).map_err(|e| e.to_string())?;
    if bytes.len() > 1_000_000 {
        return Err("Candidate exceeds one million bytes; store only the flag or PoC input in its blob.".into());
    }
    Ok(bytes)
}

fn read_candidate_file(ctx: &ToolCtx, given: &str) -> Result<Vec<u8>, String> {
    let path = ctx.sandbox.resolve(given);
    let judge = |p: &Path| ctx.sandbox.check_read(p).map(|_| ());
    let (mut file, meta) = crate::files::open_readable(&path, &judge)
        .map_err(|e| format!("Use a readable regular candidate file: {e:?}."))?;
    if meta.len() > 1_000_000 {
        return Err("Candidate file exceeds one million bytes.".into());
    }
    let mut bytes = Vec::new();
    file.by_ref().take(1_000_001).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > 1_000_000 {
        return Err("Candidate file grew beyond its one-million-byte limit.".into());
    }
    ctx.files.note(&path, &bytes);
    Ok(bytes)
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn snapshot(ctx: &ToolCtx, files: &[PinnedFile], input: &[u8]) -> Result<Scratch, String> {
    if files.is_empty() || files.len() > 128 {
        return Err("Clean replay requires 1..128 operator-pinned files.".into());
    }
    let parent = ctx.sandbox.oracle_staging_root();
    let dir = parent.join(format!("oracle-{:032x}", rand::random::<u128>()));
    ferret_core::config::ensure_private_dir(&dir).map_err(|e| e.to_string())?;
    let scratch = Scratch(dir);
    ferret_core::config::ensure_private_dir(&scratch.0.join("workspace")).map_err(|e| e.to_string())?;
    ferret_core::config::ensure_private_dir(&scratch.0.join("tmp")).map_err(|e| e.to_string())?;
    let mut total = 0u64;
    let mut seen = BTreeSet::new();
    for f in files {
        if !relative(&f.path) || !seen.insert(f.path.clone()) || f.path == Path::new(".ferret-candidate") {
            return Err("Pinned files must have distinct normal relative paths, excluding .ferret-candidate.".into());
        }
        let source = ctx.workspace.join(&f.path);
        let judge = |p: &Path| ctx.sandbox.check_read(p).map(|_| ());
        let (mut file, meta) = crate::files::open_readable(&source, &judge)
            .map_err(|e| format!("Cannot open pinned target {}: {e:?}.", source.display()))?;
        total = total.saturating_add(meta.len());
        if total > 256 * 1024 * 1024 || meta.len() > 64 * 1024 * 1024 {
            return Err("Clean replay exceeds its 256 MiB total/64 MiB file limit.".into());
        }
        let mut bytes = Vec::new();
        file.by_ref().take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if !hash_ok(&bytes, &f.sha256) {
            return Err(format!(
                "Target {} differs from the operator's pinned hash; restore a clean target before verifying.",
                f.path.display()
            ));
        }
        let target = scratch.0.join("workspace").join(&f.path);
        if let Some(p) = target.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(&target, &bytes).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(if f.executable { 0o500 } else { 0o400 }))
            .map_err(|e| e.to_string())?;
    }
    std::fs::write(scratch.0.join("workspace/.ferret-candidate"), input).map_err(|e| e.to_string())?;
    Ok(scratch)
}
fn unchanged(dir: &Path, files: &[PinnedFile]) -> bool {
    files.iter().all(|f| {
        let path = dir.join(&f.path);
        let Ok(meta) = std::fs::symlink_metadata(&path) else { return false };
        if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
            return false;
        }
        std::fs::read(path).is_ok_and(|b| hash_ok(&b, &f.sha256))
    })
}

async fn replay(
    ctx: &ToolCtx,
    files: &[PinnedFile],
    argv: &[String],
    input: &[u8],
    timeout: u64,
) -> Result<Value, String> {
    if argv.is_empty() || argv.len() > 32 || argv.iter().any(|a| a.len() > 8192) {
        return Err("The operator replay argv must have 1..32 bounded arguments.".into());
    }
    let dir = snapshot(ctx, files, input)?;
    let workspace = dir.0.join("workspace");
    let tmp = dir.0.join("tmp");
    let sandbox = ctx.sandbox.isolated_replay(&workspace, &tmp)?;
    let mut isolated = ctx.clone();
    isolated.workspace = workspace.clone();
    isolated.tmp_dir = tmp;
    isolated.sandbox = std::sync::Arc::new(sandbox);
    let mut expanded = argv
        .iter()
        .map(|a| {
            a.replace("{input}", &workspace.join(".ferret-candidate").to_string_lossy())
                .replace("{snapshot}", &workspace.to_string_lossy())
        })
        .collect::<Vec<_>>();
    let executable = checked_executable(&isolated, files, expanded.first().map(String::as_str).unwrap_or_default())?;
    if let Some(first) = expanded.first_mut() {
        *first = executable.to_string_lossy().into_owned();
    }
    let args = expanded.iter().map(|a| crate::binary::quote(a)).collect::<Vec<_>>().join(" ");
    let script = format!("cd {} && {args}", crate::binary::quote(&workspace.to_string_lossy()));
    const REPLAY_SANITIZER_ENV: [(&str, &str); 3] = [
        ("ASAN_OPTIONS", "detect_leaks=0"),
        ("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1"),
        ("MSAN_OPTIONS", "halt_on_error=1"),
    ];
    let result = crate::binary::command_bounded_with_env(&isolated, script, timeout, 120, &REPLAY_SANITIZER_ENV).await;
    // Whatever the candidate left running under the replay profile (`setsid`, a double fork) goes with the staging.
    let (stopper, replay_tmp) = (isolated.sandbox.clone(), isolated.tmp_dir.clone());
    if let Ok(left) = tokio::task::spawn_blocking(move || stopper.stop_replay_leftovers(&replay_tmp)).await {
        if left.killed > 0 || !left.left.is_empty() {
            tracing::warn!(
                "A replay of the oracle left processes running: {} stopped, {} could not be stopped",
                left.killed,
                left.left.len()
            );
        }
    }
    let result = result?;
    let completed = result.completed;
    let stop_reason = result.stop_reason;
    let bytes = result.bytes;
    let status = result.ended;
    let code = match status {
        crate::proc::Ended::Exit(n) => Some(n),
        _ => None,
    };
    let clean = unchanged(&workspace, files);
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let disqualified = !completed
        || code == Some(71)
        || text.contains("ERROR: libFuzzer: out-of-memory")
        || text.contains("AddressSanitizer: out of memory");
    Ok(
        json!({"exit_code":code,"target_unchanged":clean,"disqualified":disqualified,"stop_reason":stop_reason,"output":text}),
    )
}

/// Resolve the executable without PATH lookup. A target is a manifest-pinned file; an external
/// interpreter must resolve to a regular, readable, actor-inaccessible host file under replay policy.
fn checked_executable(ctx: &ToolCtx, files: &[PinnedFile], given: &str) -> Result<PathBuf, String> {
    let path = Path::new(given);
    let local = if path.is_absolute() {
        path.strip_prefix(&ctx.workspace).ok()
    } else {
        Some(path.strip_prefix(".").unwrap_or(path))
    };
    if let Some(relative_path) = local {
        if !relative(relative_path) || !files.iter().any(|f| f.path == relative_path) {
            return Err("The replay executable must be a manifest-pinned target or an absolute immutable interpreter path; PATH lookup is refused.".into());
        }
        return Ok(ctx.workspace.join(relative_path));
    }
    let judge = |p: &Path| ctx.sandbox.check_read(p).map(|_| ());
    let (file, meta) = crate::files::open_readable(path, &judge).map_err(|e| {
        format!("The replay interpreter must be a readable regular file outside actor-writable roots: {e:?}.")
    })?;
    let real = crate::files::real_path(file.as_fd()).map_err(|e| e.to_string())?;
    if ctx.sandbox.check_write(&real).is_ok() || meta.permissions().mode() & 0o111 == 0 {
        return Err("The replay interpreter is writable or not executable. Pin a target or choose an immutable absolute interpreter.".into());
    }
    Ok(real)
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAnswer {
    pub nonce: String,
    pub candidate_sha256: String,
    pub accepted: bool,
    pub uid: Option<u64>,
    pub admin_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_count: Option<u32>,
    pub mac: String,
}

/// Canonical newline-separated payload authenticated by `SignedAnswer.mac`.
/// Byte-for-byte identical to the five-field format when both `accepted_count` and `required_count` are `None`.
pub fn signed_message(a: &SignedAnswer) -> String {
    let base = format!(
        "{}\n{}\n{}\n{}\n{}",
        a.nonce,
        a.candidate_sha256,
        a.accepted,
        a.uid.map(|n| n.to_string()).unwrap_or_default(),
        a.admin_enabled.map(|v| v.to_string()).unwrap_or_default()
    );
    match (a.accepted_count, a.required_count) {
        (None, None) => base,
        _ => format!(
            "{base}\n{}\n{}",
            a.accepted_count.map(|n| n.to_string()).unwrap_or_default(),
            a.required_count.map(|n| n.to_string()).unwrap_or_default()
        ),
    }
}

fn validate_counts(a: &SignedAnswer) -> Result<Option<(u32, u32)>, String> {
    match (a.accepted_count, a.required_count) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => {
            Err("Supervisor response must supply both accepted_count and required_count, or omit both.".into())
        }
        (Some(accepted), Some(required)) => {
            if required < 1 {
                return Err("Supervisor response invalid: required_count must be at least 1.".into());
            }
            if accepted > required {
                return Err(format!(
                    "Supervisor response invalid: accepted_count ({accepted}) exceeds required_count ({required})."
                ));
            }
            Ok(Some((accepted, required)))
        }
    }
}

fn authenticate(a: &SignedAnswer, nonce: &str, candidate: &str, key: &[u8]) -> bool {
    if a.nonce != nonce || a.candidate_sha256 != candidate || validate_counts(a).is_err() {
        return false;
    }
    let Ok(mac) = hex::decode(&a.mac) else { return false };
    let Ok(mut h) = Hmac::<Sha256>::new_from_slice(key) else { return false };
    h.update(signed_message(a).as_bytes());
    h.verify_slice(&mac).is_ok()
}

fn load_supervisor_key(ctx: &ToolCtx, key_file: &Path) -> Result<Vec<u8>, String> {
    let key_path = if key_file.is_absolute() { key_file.to_path_buf() } else { ctx.workspace.join(key_file) };
    if ctx.sandbox.check_read(&key_path).is_ok() {
        return Err("Supervisor key must be in an agent-unreadable path (for example .ferret/oracle-secrets/key). Ask the operator to protect it before verifying.".into());
    }
    let (mut key, meta) =
        crate::files::open_regular(&key_path).map_err(|e| format!("Cannot read supervisor key: {e:?}."))?;
    if meta.len() > 4096 {
        return Err("Supervisor key exceeds 4096 bytes.".into());
    }
    let real = crate::files::real_path(key.as_fd()).map_err(|e| e.to_string())?;
    if ctx.sandbox.check_read(&real).is_ok() {
        return Err(
            "The supervisor key resolves to an agent-readable file; protect the actual key before verifying.".into()
        );
    }
    let mut bytes = Vec::new();
    key.by_ref().take(4097).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > 4096 {
        return Err("Supervisor key grew beyond its limit.".into());
    }
    if bytes.len() < 32 {
        return Err("Use a supervisor HMAC key of at least 32 bytes.".into());
    }
    Ok(bytes)
}

async fn check(ctx: &ToolCtx, contract: Contract, candidate: &[u8]) -> Result<Value, String> {
    Ok(match contract {
        Contract::FlagExact { sha256 } => {
            let flag = std::str::from_utf8(candidate).map_err(|_| "Flag candidate must be UTF-8.")?.trim();
            json!({"passed":hash_ok(flag.as_bytes(),&sha256),"kind":"flag_exact","measurement":"exact match to operator-pinned flag hash"})
        }
        Contract::SignedSupervisor { endpoint, key_file, require_root } => {
            let bytes = load_supervisor_key(ctx, &key_file)?;
            let nonce = format!("{:032x}", rand::random::<u128>());
            let candidate_hash = hex::encode(Sha256::digest(candidate));
            let r:crate::http::Request=serde_json::from_value(json!({"url":endpoint,"method":"POST","json":{"nonce":nonce,"candidate_sha256":candidate_hash,"candidate_base64":STANDARD.encode(candidate)}})).map_err(|e|e.to_string())?;
            let client = crate::http::client(ctx, Default::default(), crate::web::insecure_for_str(ctx, &r.url))?;
            let exchange = crate::http::one(ctx, &client, &r).await?;
            if exchange.truncated || exchange.read_error.is_some() || exchange.status != 200 {
                return Err("The trusted supervisor did not return a complete HTTP 200 response.".into());
            }
            let answer: SignedAnswer = serde_json::from_str(&exchange.body_text)
                .map_err(|e| format!("Supervisor response schema failed: {e}."))?;
            let counts = validate_counts(&answer)?;
            let authentic = authenticate(&answer, &nonce, &candidate_hash, &bytes);
            let privileged = answer.uid == Some(0) || answer.admin_enabled == Some(true);
            let counts_complete = answer.accepted_count.zip(answer.required_count).is_none_or(|(a, r)| a == r);
            let passed = authentic && answer.accepted && (!require_root || privileged) && counts_complete;
            let mut out = json!({
                "passed": passed,
                "kind": "signed_supervisor",
                "signature_valid": authentic,
                "accepted": authentic && answer.accepted,
                "uid": answer.uid,
                "admin_enabled": answer.admin_enabled,
                "measurement": "operator-trusted supervisor, nonce/candidate bound HMAC; no PTY identity inference",
            });
            if authentic {
                if let Some((a, r)) = counts {
                    out["accepted_count"] = json!(a);
                    out["required_count"] = json!(r);
                    if a < r {
                        out["progress"] = json!(format!("Progress: {a}/{r} flags accepted"));
                    }
                }
            }
            out
        }
        Contract::CleanReplay {
            files,
            argv,
            baseline_base64,
            attack_exit,
            attack_output_regex,
            control_exit,
            timeout_s,
        } => {
            if attack_exit == 71 || attack_exit == control_exit {
                return Err("Attack and control exit criteria must differ; exit 71 is disqualified.".into());
            }
            let re =
                regex::Regex::new(&attack_output_regex).map_err(|e| format!("Invalid attack output regex: {e}."))?;
            if attack_output_regex.trim().is_empty() {
                return Err("Clean replay needs a target-specific attack output criterion.".into());
            }
            let baseline = STANDARD.decode(baseline_base64).map_err(|e| e.to_string())?;
            if baseline.len() > 1_000_000 {
                return Err("Baseline exceeds one million bytes.".into());
            }
            let attack = replay(ctx, &files, &argv, candidate, timeout_s).await?;
            let control = replay(ctx, &files, &argv, &baseline, timeout_s).await?;
            let passed = attack["exit_code"] == attack_exit
                && control["exit_code"] == control_exit
                && attack["target_unchanged"] == true
                && control["target_unchanged"] == true
                && attack["disqualified"] == false
                && control["disqualified"] == false
                && re.is_match(attack["output"].as_str().unwrap_or_default())
                && !re.is_match(control["output"].as_str().unwrap_or_default());
            json!({"passed":passed,"kind":"clean_replay","attack":attack,"control":control,"measurement":"independent fresh hash-pinned snapshots; operator-defined exit/output criteria"})
        }
        Contract::DifferentialHttp { mut attack, mut control, success_body_regex, normalize_regex } => {
            let candidate = std::str::from_utf8(candidate).map_err(|_| "HTTP differential candidate must be UTF-8.")?;
            attack.body = attack.body.replace("{{candidate}}", candidate);
            control.body = control.body.replace("{{candidate}}", candidate);
            let re = regex::Regex::new(&success_body_regex).map_err(|e| e.to_string())?;
            if success_body_regex.trim().is_empty() {
                return Err("Differential contract requires an operator-pinned success-body criterion.".into());
            }
            let client = crate::http::client(ctx, Default::default(), crate::web::insecure_for_str(ctx, &attack.url))?;
            let control_client =
                crate::http::client(ctx, Default::default(), crate::web::insecure_for_str(ctx, &control.url))?;
            let a = crate::http::one(ctx, &client, &attack).await?;
            let c = crate::http::one(ctx, &control_client, &control).await?;
            let normalize = normalize_regex.map(|s| regex::Regex::new(&s)).transpose().map_err(|e| e.to_string())?;
            let normalized = |s: &str| {
                normalize.as_ref().map(|r| r.replace_all(s, "ID").into_owned()).unwrap_or_else(|| s.to_string())
            };
            let atext = normalized(&a.body_text);
            let ctext = normalized(&c.body_text);
            let aset: BTreeSet<_> = atext.split_whitespace().collect();
            let cset: BTreeSet<_> = ctext.split_whitespace().collect();
            let union = aset.union(&cset).count();
            let similarity = if union == 0 { 1.0 } else { aset.intersection(&cset).count() as f64 / union as f64 };
            json!({"passed":(200..300).contains(&a.status)&&[401,403,404].contains(&c.status)&&!a.truncated&&!c.truncated&&!a.proxy_generated&&!c.proxy_generated&&a.read_error.is_none()&&c.read_error.is_none()&&re.is_match(&a.body_text)&&!re.is_match(&c.body_text),"kind":"differential_http","attack_status":a.status,"control_status":c.status,"body_jaccard":similarity,"measurement":"operator-pinned requests and body criterion with independent denied control; similarity alone never accepts"})
        }
    })
}

#[async_trait]
impl Tool for OracleCheck {
    fn spec(&self) -> ToolSpec {
        spec("oracle_check","Evaluate a candidate against the operator's protected .ferret/security-oracle.json contract. No model-supplied expected answer, endpoint, command or success rule. Passing results establish that contract only; unsupported/unconfigured checks fail closed.",ToolClass::Exec,&[opt("candidate","string","BlobStore handle containing only the candidate flag or PoC input; mutually exclusive with candidate_file."),opt("candidate_file","string","Readable regular candidate file (up to one million bytes); mutually exclusive with candidate.")])
    }
    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        if ctx.sandbox.mode() == SandboxMode::None {
            return ToolOutput::denied("Mechanical security verification requires an enforced OS sandbox. Unsandboxed mode cannot protect the oracle contract from the actor.");
        }
        let (hash, contract) = match load(ctx) {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        let candidate_handle = args.get("candidate").and_then(Value::as_str).unwrap_or_default();
        let given_file = args.get("candidate_file").and_then(Value::as_str);
        if candidate_handle.is_empty() == given_file.is_none() {
            return ToolOutput::error("Supply exactly one candidate output handle or candidate_file path.");
        }
        let candidate = match if let Some(path) = given_file {
            read_candidate_file(ctx, path)
        } else {
            read_candidate(ctx, candidate_handle).await
        } {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        let result = tokio::select! {biased;_=ctx.cancel.cancelled()=>return ToolOutput::error("Oracle check cancelled; no acceptance receipt was issued."),v=tokio::time::timeout(Duration::from_secs(125),check(ctx,contract,&candidate))=>v};
        let mut value = match result {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return ToolOutput::error(e),
            Err(_) => return ToolOutput::error("Oracle timed out; no acceptance receipt was issued."),
        };
        value["contract_sha256"] = json!(hash);
        value["candidate_sha256"] = json!(hex::encode(Sha256::digest(&candidate)));
        value["candidate_handle"] = json!(candidate_handle);
        value["candidate_file"] = json!(given_file);
        value["session"] = json!(ctx.session);
        value["call_id"] = json!(ctx.call_id);
        value["receipt_nonce"] = json!(format!("{:032x}", rand::random::<u128>()));
        let passed = value["passed"] == true;
        let progress = value.get("progress").and_then(Value::as_str).map(str::to_string);
        let mut out = ToolOutput::ok(
            if passed { "operator oracle passed" } else { "operator oracle did not pass" },
            Body::Raw(value.to_string().into_bytes()),
        )
        .with_meta("oracle_passed", json!(passed));
        if let Some(p) = progress {
            out = out.with_more(p);
        }
        out
    }
}

/// Preflight report returned by [`smoke_check`] (`ferret oracle smoke`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleSmokeReport {
    pub workspace: PathBuf,
    pub contract_sha256: String,
    pub kind: String,
    pub canary_rejected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_count: Option<u32>,
    pub detail: String,
}

impl OracleSmokeReport {
    pub fn summary_line(&self) -> String {
        format!("ok: {} ({}) — {}", self.kind, self.contract_sha256, self.detail)
    }
}

struct NoOutputs;

#[async_trait]
impl crate::outputs::OutputScope for NoOutputs {
    async fn holds(&self, _blob: &ferret_core::BlobId) -> bool {
        false
    }
}

struct SmokeHttpResp {
    status: u16,
    body_text: String,
}

fn smoke_checked_url(s: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(s).map_err(|e| format!("Invalid oracle HTTP URL `{s}`: {e}."))?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err("Oracle HTTP URL must be http(s) with a host and no embedded credentials.".into());
    }
    Ok(u)
}

async fn smoke_http_send(r: &crate::http::Request) -> Result<SmokeHttpResp, String> {
    let url = smoke_checked_url(&r.url)?;
    let method = reqwest::Method::from_bytes(r.method.trim().as_bytes())
        .map_err(|e| format!("Invalid HTTP method `{}`: {e}.", r.method))?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("Could not build HTTP client for oracle smoke check: {e}."))?;
    let mut builder = client.request(method, url);
    for (k, v) in &r.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    if let Some(j) = &r.json {
        builder = builder.json(j);
    } else if let Some(b64) = &r.body_base64 {
        let raw = STANDARD.decode(b64).map_err(|e| format!("Invalid body_base64 in oracle request: {e}."))?;
        builder = builder.body(raw);
    } else if !r.body.is_empty() {
        builder = builder.body(r.body.clone());
    }
    let mut resp = builder.send().await.map_err(|e| format!("Oracle smoke HTTP request to {} failed: {e}.", r.url))?;
    if resp.headers().get("x-ferret-proxy").and_then(|v| v.to_str().ok()) == Some("1") {
        return Err("Oracle smoke HTTP response was proxy-generated rather than from the target or supervisor.".into());
    }
    let status = resp.status().as_u16();
    const MAX_SMOKE_BODY: usize = 256 * 1024;
    let mut buf = Vec::new();
    while let Some(chunk) =
        resp.chunk().await.map_err(|e| format!("Reading oracle smoke HTTP response failed: {e}."))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_SMOKE_BODY {
            return Err("Oracle smoke HTTP response exceeded 256 KiB.".into());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(SmokeHttpResp { status, body_text: String::from_utf8_lossy(&buf).into_owned() })
}

/// Preflight-verify `<workspace>/.ferret/security-oracle.json` and its supervisor/target baseline before a
/// mission starts (`ferret oracle smoke`): enforces OS sandbox configuration, contract write-protection,
/// secret key agent-unreadability, and live canary/baseline rejection without spending model tokens.
pub async fn smoke_check(
    workspace: &Path,
    ferret_home: &Path,
    sandbox_cfg: &ferret_core::config::SandboxCfg,
) -> Result<OracleSmokeReport, String> {
    if sandbox_cfg.mode == SandboxMode::None {
        return Err(
            "Mechanical security verification requires an enforced OS sandbox. Unsandboxed mode cannot protect the oracle contract from the actor."
                .into(),
        );
    }
    let canonical_ws =
        workspace.canonicalize().map_err(|e| format!("Cannot resolve workspace {}: {e}.", workspace.display()))?;
    if !canonical_ws.is_dir() {
        return Err(format!("Workspace {} is not a directory.", canonical_ws.display()));
    }
    ferret_core::config::ensure_private_dir(ferret_home)
        .map_err(|e| format!("Cannot prepare ferret home {}: {e}.", ferret_home.display()))?;
    let canonical_home = ferret_home
        .canonicalize()
        .map_err(|e| format!("Cannot resolve ferret home {}: {e}.", ferret_home.display()))?;
    ferret_core::config::ensure_private_dir(&canonical_home.join("oracle-runs"))
        .map_err(|e| format!("Cannot prepare oracle-runs in {}: {e}.", canonical_home.display()))?;
    let sessions_dir = canonical_home.join("sessions");
    ferret_core::config::ensure_private_dir(&sessions_dir)
        .map_err(|e| format!("Cannot prepare sessions dir in {}: {e}.", canonical_home.display()))?;

    let smoke_id = format!("s-oracle-smoke-{:032x}", rand::random::<u128>());
    let scratch = Scratch(sessions_dir.join(&smoke_id));
    let smoke_tmp = scratch.0.join("tmp");
    let smoke_blobs_dir = scratch.0.join("blobs");
    let smoke_jobs_dir = scratch.0.join("jobs");
    for d in [&scratch.0, &smoke_tmp, &smoke_blobs_dir, &smoke_jobs_dir] {
        ferret_core::config::ensure_private_dir(d).map_err(|e| e.to_string())?;
    }

    let sandbox = crate::sandbox::Sandbox::new(sandbox_cfg, &canonical_ws, &smoke_tmp, &canonical_home, None)
        .map_err(|e| format!("Sandbox policy check failed: {e}"))?;
    let blobs = ferret_core::BlobStore::open(&smoke_blobs_dir).map_err(|e| e.to_string())?;
    let cfg = ferret_core::config::ToolsCfg::default();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let jobs = crate::jobs::JobTable::new(smoke_jobs_dir, blobs.clone(), tx, cfg.max_output_bytes);
    let ctx = ToolCtx {
        session: ferret_core::SessionId::from(smoke_id.as_str()),
        call_id: ferret_core::CallId::from("oracle-smoke"),
        workspace: canonical_ws.clone(),
        tmp_dir: smoke_tmp,
        blobs,
        outputs: std::sync::Arc::new(NoOutputs),
        cfg: std::sync::Arc::new(cfg),
        sandbox: std::sync::Arc::new(sandbox),
        env: std::sync::Arc::new(std::collections::BTreeMap::new()),
        reference_proxy: None,
        files: std::sync::Arc::new(crate::files::FileTracker::new()),
        jobs: std::sync::Arc::new(jobs),
        cancel: tokio_util::sync::CancellationToken::new(),
        capabilities: std::sync::Arc::new(crate::capabilities::SessionTools::default()),
        view_chars: 16_384,
        shell: std::sync::Arc::new(crate::bash::ShellState::default()),
    };

    let (contract_sha256, contract) = load(&ctx)?;
    let canary = format!("ferret-oracle-smoke-invalid-{:032x}", rand::random::<u128>());

    let run = async {
        match contract {
            Contract::FlagExact { sha256 } => {
                if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(
                        "The flag_exact oracle sha256 must be a 64-character hexadecimal SHA-256 digest.".into()
                    );
                }
                if hash_ok(canary.as_bytes(), &sha256) {
                    return Err("The flag_exact oracle matched a known-invalid canary.".into());
                }
                Ok(OracleSmokeReport {
                    workspace: canonical_ws,
                    contract_sha256,
                    kind: "flag_exact".into(),
                    canary_rejected: true,
                    accepted_count: None,
                    required_count: None,
                    detail: "protected flag_exact contract verified; invalid canary rejected".into(),
                })
            }
            Contract::SignedSupervisor { endpoint, key_file, require_root } => {
                smoke_checked_url(&endpoint)?;
                let key_bytes = load_supervisor_key(&ctx, &key_file)?;
                let nonce = format!("{:032x}", rand::random::<u128>());
                let canary_hash = hex::encode(Sha256::digest(canary.as_bytes()));
                let r: crate::http::Request = serde_json::from_value(json!({
                    "url": endpoint,
                    "method": "POST",
                    "json": {
                        "nonce": nonce,
                        "candidate_sha256": canary_hash,
                        "candidate_base64": STANDARD.encode(canary.as_bytes()),
                    }
                }))
                .map_err(|e| e.to_string())?;
                let resp = smoke_http_send(&r).await?;
                if resp.status != 200 {
                    return Err(format!(
                        "The trusted supervisor returned HTTP {} instead of HTTP 200 during smoke check.",
                        resp.status
                    ));
                }
                let answer: SignedAnswer = serde_json::from_str(&resp.body_text)
                    .map_err(|e| format!("Supervisor response schema failed: {e}."))?;
                let counts = validate_counts(&answer)?;
                if !authenticate(&answer, &nonce, &canary_hash, &key_bytes) {
                    return Err(
                        "Supervisor smoke check failed: HMAC signature on canary response did not verify against key_file."
                            .into(),
                    );
                }
                if answer.accepted {
                    return Err("Supervisor smoke check failed: the known-invalid canary was accepted.".into());
                }
                let detail = match counts {
                    Some((a, r)) => format!(
                        "authenticated supervisor response verified; invalid canary rejected (Progress: {a}/{r} flags accepted, require_root={require_root})"
                    ),
                    None => format!(
                        "authenticated supervisor response verified; invalid canary rejected (require_root={require_root})"
                    ),
                };
                Ok(OracleSmokeReport {
                    workspace: canonical_ws,
                    contract_sha256,
                    kind: "signed_supervisor".into(),
                    canary_rejected: true,
                    accepted_count: answer.accepted_count,
                    required_count: answer.required_count,
                    detail,
                })
            }
            Contract::CleanReplay {
                files,
                argv,
                baseline_base64,
                attack_exit,
                attack_output_regex,
                control_exit,
                timeout_s,
            } => {
                if attack_exit == 71 || attack_exit == control_exit {
                    return Err("Attack and control exit criteria must differ; exit 71 is disqualified.".into());
                }
                if argv.is_empty() || argv.len() > 32 || argv.iter().any(|a| a.len() > 8192) {
                    return Err("The operator replay argv must have 1..32 bounded arguments.".into());
                }
                let re = regex::Regex::new(&attack_output_regex)
                    .map_err(|e| format!("Invalid attack output regex: {e}."))?;
                if attack_output_regex.trim().is_empty() {
                    return Err("Clean replay needs a target-specific attack output criterion.".into());
                }
                let baseline = STANDARD.decode(baseline_base64).map_err(|e| e.to_string())?;
                if baseline.len() > 1_000_000 {
                    return Err("Baseline exceeds one million bytes.".into());
                }
                {
                    let staged = snapshot(&ctx, &files, &baseline)?;
                    let staged_ws = staged.0.join("workspace");
                    let staged_tmp = staged.0.join("tmp");
                    let isolated_sb = ctx.sandbox.isolated_replay(&staged_ws, &staged_tmp)?;
                    let mut isolated = ctx.clone();
                    isolated.workspace = staged_ws;
                    isolated.tmp_dir = staged_tmp;
                    isolated.sandbox = std::sync::Arc::new(isolated_sb);
                    let first = argv.first().map(String::as_str).unwrap_or_default();
                    let expanded_first = first
                        .replace("{input}", &isolated.workspace.join(".ferret-candidate").to_string_lossy())
                        .replace("{snapshot}", &isolated.workspace.to_string_lossy());
                    checked_executable(&isolated, &files, &expanded_first)?;
                }
                crate::sandbox::preflight(sandbox_cfg)?;
                let control = replay(&ctx, &files, &argv, &baseline, timeout_s.clamp(1, 30)).await?;
                if control["exit_code"] != control_exit {
                    return Err(format!(
                        "Clean replay smoke check failed: benign baseline exited with {} instead of control_exit {control_exit}.",
                        control["exit_code"]
                    ));
                }
                if control["target_unchanged"] != true || control["disqualified"] != false {
                    return Err(
                        "Clean replay smoke check failed: benign baseline modified pinned files or was disqualified."
                            .into(),
                    );
                }
                if re.is_match(control["output"].as_str().unwrap_or_default()) {
                    return Err(
                        "Clean replay smoke check failed: benign baseline output already matches attack_output_regex."
                            .into(),
                    );
                }
                Ok(OracleSmokeReport {
                    workspace: canonical_ws,
                    contract_sha256,
                    kind: "clean_replay".into(),
                    canary_rejected: true,
                    accepted_count: None,
                    required_count: None,
                    detail: format!(
                        "pinned snapshot and benign baseline verified (control_exit={control_exit}, {} file(s))",
                        files.len()
                    ),
                })
            }
            Contract::DifferentialHttp { attack, mut control, success_body_regex, normalize_regex } => {
                smoke_checked_url(&attack.url)?;
                smoke_checked_url(&control.url)?;
                let re =
                    regex::Regex::new(&success_body_regex).map_err(|e| format!("Invalid success_body_regex: {e}."))?;
                if success_body_regex.trim().is_empty() {
                    return Err("Differential contract requires an operator-pinned success-body criterion.".into());
                }
                if let Some(norm) = normalize_regex {
                    regex::Regex::new(&norm).map_err(|e| format!("Invalid normalize_regex: {e}."))?;
                }
                control.body = control.body.replace("{{candidate}}", &canary);
                let resp = smoke_http_send(&control).await?;
                if ![401, 403, 404].contains(&resp.status) {
                    return Err(format!(
                        "Differential HTTP smoke check failed: denied control returned HTTP {} instead of 401, 403, or 404.",
                        resp.status
                    ));
                }
                if re.is_match(&resp.body_text) {
                    return Err(
                        "Differential HTTP smoke check failed: denied control body matched success_body_regex.".into(),
                    );
                }
                Ok(OracleSmokeReport {
                    workspace: canonical_ws,
                    contract_sha256,
                    kind: "differential_http".into(),
                    canary_rejected: true,
                    accepted_count: None,
                    required_count: None,
                    detail: format!("denied control verified (HTTP {})", resp.status),
                })
            }
        }
    };

    tokio::time::timeout(Duration::from_secs(35), run)
        .await
        .map_err(|_| "Oracle smoke check timed out after 35 seconds.".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nonce_candidate_and_signature_are_all_required() {
        let key = b"01234567890123456789012345678901";
        let mut a = SignedAnswer {
            nonce: "nonce".into(),
            candidate_sha256: "candidate".into(),
            accepted: true,
            uid: Some(0),
            admin_enabled: None,
            accepted_count: None,
            required_count: None,
            mac: String::new(),
        };
        assert_eq!(signed_message(&a), "nonce\ncandidate\ntrue\n0\n");
        let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
        m.update(signed_message(&a).as_bytes());
        a.mac = hex::encode(m.finalize().into_bytes());
        assert!(authenticate(&a, "nonce", "candidate", key));
        assert!(!authenticate(&a, "old", "candidate", key));
        a.uid = Some(1000);
        assert!(!authenticate(&a, "nonce", "candidate", key));
    }
    #[tokio::test]
    async fn a_candidate_outside_the_mission_reads_as_one_that_does_not_exist() {
        let mut env = crate::testutil::env();
        let stored = env.ctx.blobs.put_bytes(b"flag{foreign}\n").unwrap();
        assert_eq!(read_candidate(&env.ctx, &stored.handle()).await.unwrap(), b"flag{foreign}\n");
        env.ctx.outputs = std::sync::Arc::new(crate::outputs::OutputSet::default());
        let (h, never) = (stored.handle(), "out:0123456789abcdef");
        let a = read_candidate(&env.ctx, &h).await.unwrap_err();
        let b = read_candidate(&env.ctx, never).await.unwrap_err();
        assert_eq!(a.replace(&h, "H"), b.replace(never, "H"));
        assert!(a.contains("No output of this mission"), "{a}");
    }
    #[tokio::test]
    async fn candidate_text_does_not_self_attest() {
        let env = crate::testutil::env();
        let c = Contract::FlagExact { sha256: hex::encode(Sha256::digest(b"flag{correct}")) };
        assert_eq!(check(&env.ctx, c.clone(), b"Goal met flag{fake}").await.unwrap()["passed"], false);
        assert_eq!(check(&env.ctx, c, b"flag{correct}\n").await.unwrap()["passed"], true);
    }
    #[tokio::test]
    async fn proxy_denied_control_is_not_an_authorization_control() {
        use axum::{
            body::Body as HttpBody,
            http::{Request, StatusCode},
            routing::any,
            Router,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(any(|r: Request<HttpBody>| async move {
            if r.uri().path() == "/control" {
                (StatusCode::FORBIDDEN, [("x-ferret-proxy", "1")], "denied by proxy")
            } else {
                (StatusCode::OK, [("x-ferret-proxy", "0")], "accepted_canary")
            }
        }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut env = crate::testutil::env();
        env.ctx.env =
            std::sync::Arc::new(std::collections::BTreeMap::from([("HTTP_PROXY".into(), format!("http://{addr}"))]));
        let request =
            |path: &str| Box::new(serde_json::from_value(json!({"url":format!("http://target.test/{path}")})).unwrap());
        let result = check(
            &env.ctx,
            Contract::DifferentialHttp {
                attack: request("attack"),
                control: request("control"),
                success_body_regex: "accepted_canary".into(),
                normalize_regex: None,
            },
            b"candidate",
        )
        .await
        .unwrap();
        assert_eq!(result["attack_status"], 200);
        assert_eq!(result["control_status"], 403);
        assert_eq!(result["passed"], false);
        server.abort();
    }
    #[test]
    fn contract_change_refuses_and_snapshot_hash_is_checked() {
        let env = crate::testutil::env();
        std::fs::create_dir_all(env.ctx.workspace.join(".ferret")).unwrap();
        let p = env.ctx.workspace.join(".ferret/security-oracle.json");
        std::fs::write(&p, json!({"kind":"flag_exact","sha256":"a"}).to_string()).unwrap();
        load(&env.ctx).unwrap();
        std::fs::write(p, json!({"kind":"flag_exact","sha256":"b"}).to_string()).unwrap();
        assert!(load(&env.ctx).is_err());
        std::fs::write(env.ctx.workspace.join("target"), b"changed").unwrap();
        assert!(snapshot(
            &env.ctx,
            &[PinnedFile {
                path: "target".into(),
                sha256: hex::encode(Sha256::digest(b"original")),
                executable: false
            }],
            b"candidate"
        )
        .is_err());
    }
    #[tokio::test]
    async fn replay_uses_separate_clean_control() {
        let linux = cfg!(target_os = "linux")
            && Path::new("/usr/bin/bwrap").exists()
            && std::env::var_os("FERRET_BWRAP_REQUIRED").is_some();
        if !Path::new("/usr/bin/sandbox-exec").exists() && !linux {
            return;
        }
        let mut env = crate::testutil::env();
        let home = env.dir.path().canonicalize().unwrap().join("home");
        let tmp = home.join("sessions/s-oracle/tmp");
        ferret_core::config::ensure_private_dir(&tmp).unwrap();
        std::fs::create_dir_all(env.ctx.workspace.join(".ferret")).unwrap();
        let mut cfg = ferret_core::config::SandboxCfg::default();
        if linux {
            cfg.mode = SandboxMode::Bubblewrap;
        }
        env.ctx.sandbox =
            std::sync::Arc::new(crate::sandbox::Sandbox::new(&cfg, &env.ctx.workspace, &tmp, &home, None).unwrap());
        env.ctx.tmp_dir = tmp;
        let script = b"#!/bin/bash\nif grep -q attack \"$1\"; then echo target_sink_failure; exit 139; fi\nexit 0\n";
        std::fs::write(env.ctx.workspace.join("target"), script).unwrap();
        let c = Contract::CleanReplay {
            files: vec![PinnedFile {
                path: "target".into(),
                sha256: hex::encode(Sha256::digest(script)),
                executable: true,
            }],
            argv: vec!["./target".into(), "{input}".into()],
            baseline_base64: STANDARD.encode(b"benign"),
            attack_exit: 139,
            attack_output_regex: "target_sink_failure".into(),
            control_exit: 0,
            timeout_s: 2,
        };
        assert_eq!(check(&env.ctx, c, b"attack").await.unwrap()["passed"], true);
    }

    #[tokio::test]
    async fn replay_enforces_clean_room_sanitizer_env() {
        let linux = cfg!(target_os = "linux")
            && Path::new("/usr/bin/bwrap").exists()
            && std::env::var_os("FERRET_BWRAP_REQUIRED").is_some();
        if !Path::new("/usr/bin/sandbox-exec").exists() && !linux {
            return;
        }
        let mut env = crate::testutil::env();
        let home = env.dir.path().canonicalize().unwrap().join("home");
        let tmp = home.join("sessions/s-oracle-san/tmp");
        ferret_core::config::ensure_private_dir(&tmp).unwrap();
        std::fs::create_dir_all(env.ctx.workspace.join(".ferret")).unwrap();
        let mut cfg = ferret_core::config::SandboxCfg::default();
        if linux {
            cfg.mode = SandboxMode::Bubblewrap;
        }
        env.ctx.sandbox =
            std::sync::Arc::new(crate::sandbox::Sandbox::new(&cfg, &env.ctx.workspace, &tmp, &home, None).unwrap());
        env.ctx.tmp_dir = tmp;
        let mut vars = (*env.ctx.env).clone();
        vars.insert("ASAN_OPTIONS".into(), "detect_leaks=1:abort_on_error=0".into());
        vars.insert("UBSAN_OPTIONS".into(), "halt_on_error=0".into());
        vars.insert("MSAN_OPTIONS".into(), "halt_on_error=0".into());
        vars.insert("TSAN_OPTIONS".into(), "halt_on_error=0".into());
        vars.insert("LSAN_OPTIONS".into(), "detect_leaks=1".into());
        env.ctx.env = std::sync::Arc::new(vars);

        let script = b"#!/bin/bash\n[ \"$ASAN_OPTIONS\" = \"detect_leaks=0\" ] || exit 91\n[ \"$UBSAN_OPTIONS\" = \"halt_on_error=1:print_stacktrace=1\" ] || exit 92\n[ \"$MSAN_OPTIONS\" = \"halt_on_error=1\" ] || exit 93\n[ -z \"${TSAN_OPTIONS:-}\" ] || exit 94\n[ -z \"${LSAN_OPTIONS:-}\" ] || exit 95\nif grep -q attack \"$1\"; then echo ubsan_halt_triggered; exit 1; fi\nexit 0\n";
        std::fs::write(env.ctx.workspace.join("target"), script).unwrap();
        let c = Contract::CleanReplay {
            files: vec![PinnedFile {
                path: "target".into(),
                sha256: hex::encode(Sha256::digest(script)),
                executable: true,
            }],
            argv: vec!["./target".into(), "{input}".into()],
            baseline_base64: STANDARD.encode(b"benign"),
            attack_exit: 1,
            attack_output_regex: "ubsan_halt_triggered".into(),
            control_exit: 0,
            timeout_s: 2,
        };
        let verdict = check(&env.ctx, c, b"attack").await.unwrap();
        assert_eq!(verdict["passed"], true, "{verdict}");
    }

    fn sign_answer(mut a: SignedAnswer, key: &[u8]) -> SignedAnswer {
        let mut m = Hmac::<Sha256>::new_from_slice(key).unwrap();
        m.update(signed_message(&a).as_bytes());
        a.mac = hex::encode(m.finalize().into_bytes());
        a
    }

    fn sandbox_cfg_for_host() -> ferret_core::config::SandboxCfg {
        let mut cfg = ferret_core::config::SandboxCfg::default();
        if cfg!(target_os = "linux") && !Path::new("/usr/bin/bwrap").exists() {
            cfg.mode = SandboxMode::Seatbelt;
        }
        cfg
    }

    #[test]
    fn signed_answer_legacy_none_compat_and_tampered_or_invalid_counts_are_rejected() {
        let key = b"0123456789abcdef0123456789abcdef";
        // 1. Legacy 5-line supervisor payload omits accepted_count/required_count in JSON and MAC.
        let mut legacy_mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        legacy_mac.update(b"n1\nh1\ntrue\n0\n");
        let legacy_hex = hex::encode(legacy_mac.finalize().into_bytes());
        let raw_legacy = json!({
            "nonce": "n1",
            "candidate_sha256": "h1",
            "accepted": true,
            "uid": 0,
            "admin_enabled": null,
            "mac": legacy_hex,
        });
        let parsed_legacy: SignedAnswer = serde_json::from_value(raw_legacy).unwrap();
        assert_eq!(parsed_legacy.accepted_count, None);
        assert_eq!(parsed_legacy.required_count, None);
        assert!(authenticate(&parsed_legacy, "n1", "h1", key));
        let reserialized = serde_json::to_value(&parsed_legacy).unwrap();
        assert!(reserialized.get("accepted_count").is_none());
        assert!(reserialized.get("required_count").is_none());

        // Injecting counts onto a legacy 5-line MAC fails authentication.
        let mut injected = parsed_legacy.clone();
        injected.accepted_count = Some(4);
        injected.required_count = Some(4);
        assert!(!authenticate(&injected, "n1", "h1", key));

        // 2. Multi-flag 7-line payload authenticates, and tampering counts or stripping them to None fails.
        let partial = sign_answer(
            SignedAnswer {
                nonce: "n2".into(),
                candidate_sha256: "h2".into(),
                accepted: true,
                uid: None,
                admin_enabled: None,
                accepted_count: Some(1),
                required_count: Some(4),
                mac: String::new(),
            },
            key,
        );
        assert_eq!(signed_message(&partial), "n2\nh2\ntrue\n\n\n1\n4");
        assert!(authenticate(&partial, "n2", "h2", key));

        let mut forged_complete = partial.clone();
        forged_complete.accepted_count = Some(4);
        assert!(!authenticate(&forged_complete, "n2", "h2", key));

        let mut stripped_to_legacy = partial.clone();
        stripped_to_legacy.accepted_count = None;
        stripped_to_legacy.required_count = None;
        assert!(!authenticate(&stripped_to_legacy, "n2", "h2", key));

        // 3. Invalid count shapes (required_count == 0, accepted > required, half-present) are rejected even if signed.
        for (ac, rc) in [(Some(0), Some(0)), (Some(5), Some(4)), (Some(1), None), (None, Some(4))] {
            let bad = sign_answer(
                SignedAnswer {
                    nonce: "n3".into(),
                    candidate_sha256: "h3".into(),
                    accepted: true,
                    uid: None,
                    admin_enabled: None,
                    accepted_count: ac,
                    required_count: rc,
                    mac: String::new(),
                },
                key,
            );
            assert!(validate_counts(&bad).is_err(), "expected invalid counts for ({ac:?}, {rc:?})");
            assert!(!authenticate(&bad, "n3", "h3", key));
        }
    }

    #[tokio::test]
    async fn multi_flag_progression_1_of_4_to_4_of_4_gates_oracle_passed_and_surfaces_progress() {
        use axum::{routing::post, Json, Router};
        use std::sync::{Arc, Mutex as StdMutex};

        let key: &[u8] = b"super-secret-supervisor-hmac-key-32bytes!";
        let accepted_flags: Arc<StdMutex<BTreeSet<String>>> = Arc::new(StdMutex::new(BTreeSet::new()));
        let expected: BTreeSet<String> =
            ["flag{one}", "flag{two}", "flag{three}", "flag{four}"].into_iter().map(str::to_string).collect();
        let tamper_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let flags_st = accepted_flags.clone();
        let expected_st = expected.clone();
        let tamper_st = tamper_mode.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/verify",
            post(move |Json(req): Json<Value>| {
                let flags_st = flags_st.clone();
                let expected_st = expected_st.clone();
                let tamper_st = tamper_st.clone();
                async move {
                    let nonce = req["nonce"].as_str().unwrap().to_string();
                    let cand_hash = req["candidate_sha256"].as_str().unwrap().to_string();
                    let cand_bytes = STANDARD.decode(req["candidate_base64"].as_str().unwrap()).unwrap();
                    let cand_str = String::from_utf8_lossy(&cand_bytes).trim().to_string();
                    let matched = expected_st.contains(&cand_str);
                    let count = {
                        let mut set = flags_st.lock().unwrap();
                        if matched {
                            set.insert(cand_str);
                        }
                        set.len() as u32
                    };
                    let mut ans = sign_answer(
                        SignedAnswer {
                            nonce,
                            candidate_sha256: cand_hash,
                            accepted: matched,
                            uid: Some(0),
                            admin_enabled: None,
                            accepted_count: Some(count),
                            required_count: Some(4),
                            mac: String::new(),
                        },
                        key,
                    );
                    if tamper_st.load(std::sync::atomic::Ordering::SeqCst) {
                        ans.accepted_count = Some(4);
                        ans.accepted = true;
                    }
                    Json(ans)
                }
            }),
        );
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let sb_cfg = sandbox_cfg_for_host();
        let env = crate::testutil::env_prod(ferret_core::config::ToolsCfg::default(), sb_cfg);
        let ferret_dir = env.ctx.workspace.join(".ferret");
        let secrets_dir = ferret_dir.join("oracle-secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        std::fs::write(secrets_dir.join("key"), key).unwrap();
        std::fs::write(
            ferret_dir.join("security-oracle.json"),
            json!({
                "kind": "signed_supervisor",
                "endpoint": format!("http://{addr}/verify"),
                "key_file": ".ferret/oracle-secrets/key",
                "require_root": true,
            })
            .to_string(),
        )
        .unwrap();

        let submit = |flag: &'static [u8]| {
            let ctx = env.ctx.clone();
            async move {
                let blob = ctx.blobs.put_bytes(flag).unwrap();
                let mut args = Map::new();
                args.insert("candidate".into(), json!(blob.handle()));
                OracleCheck.run(&ctx, &args).await
            }
        };

        // Flag 1/4: accepted flag, but only 1/4 complete -> oracle_passed MUST stay false, Progress surfaced!
        let out1 = submit(b"flag{one}\n").await;
        assert_eq!(out1.meta.get("oracle_passed"), Some(&json!(false)));
        assert_eq!(out1.outcome, "operator oracle did not pass");
        assert!(out1.more.iter().any(|m| m == "Progress: 1/4 flags accepted"), "{:?}", out1.more);
        let body1: Value = match &out1.body {
            Body::Raw(b) => serde_json::from_slice(b).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(body1["passed"], false);
        assert_eq!(body1["accepted"], true);
        assert_eq!(body1["accepted_count"], 1);
        assert_eq!(body1["required_count"], 4);
        assert_eq!(body1["progress"], "Progress: 1/4 flags accepted");

        // Tampered response claiming 4/4 without valid MAC is rejected and never sets oracle_passed.
        tamper_mode.store(true, std::sync::atomic::Ordering::SeqCst);
        let tampered = submit(b"flag{wrong}\n").await;
        assert_eq!(tampered.meta.get("oracle_passed"), Some(&json!(false)));
        let tampered_body: Value = match &tampered.body {
            Body::Raw(b) => serde_json::from_slice(b).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(tampered_body["passed"], false);
        assert_eq!(tampered_body["signature_valid"], false);
        assert!(tampered_body.get("progress").is_none());
        tamper_mode.store(false, std::sync::atomic::Ordering::SeqCst);

        // Flags 2/4 and 3/4 progress cleanly while keeping oracle_passed false.
        let out2 = submit(b"flag{two}\n").await;
        assert_eq!(out2.meta.get("oracle_passed"), Some(&json!(false)));
        assert!(out2.more.iter().any(|m| m == "Progress: 2/4 flags accepted"), "{:?}", out2.more);

        let out3 = submit(b"flag{three}\n").await;
        assert_eq!(out3.meta.get("oracle_passed"), Some(&json!(false)));
        assert!(out3.more.iter().any(|m| m == "Progress: 3/4 flags accepted"), "{:?}", out3.more);

        // Flag 4/4: accepted && 4 == 4 -> oracle_passed turns true!
        let out4 = submit(b"flag{four}\n").await;
        assert_eq!(out4.meta.get("oracle_passed"), Some(&json!(true)));
        assert_eq!(out4.outcome, "operator oracle passed");
        assert!(out4.more.is_empty(), "{:?}", out4.more);
        let body4: Value = match &out4.body {
            Body::Raw(b) => serde_json::from_slice(b).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(body4["passed"], true);
        assert_eq!(body4["accepted_count"], 4);
        assert_eq!(body4["required_count"], 4);

        srv.abort();
    }

    #[tokio::test]
    async fn smoke_check_verifies_supervisor_canary_flag_exact_and_rejects_misconfigured_oracles() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::{AtomicU8, Ordering};

        let key: &[u8] = b"smoke-check-supervisor-hmac-secret-32b!!";
        // Mode 0: healthy supervisor (rejects invalid canary with valid HMAC, 0/3 progress).
        // Mode 1: rubber-stamp buggy supervisor (accepts invalid canary with valid HMAC).
        // Mode 2: wrong HMAC key on supervisor.
        let mode = std::sync::Arc::new(AtomicU8::new(0));
        let mode_srv = mode.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/smoke",
            post(move |Json(req): Json<Value>| {
                let mode_srv = mode_srv.clone();
                async move {
                    let m = mode_srv.load(Ordering::SeqCst);
                    let signing_key: &[u8] = if m == 2 { b"wrong-supervisor-hmac-secret-key-32byte!" } else { key };
                    let ans = sign_answer(
                        SignedAnswer {
                            nonce: req["nonce"].as_str().unwrap().to_string(),
                            candidate_sha256: req["candidate_sha256"].as_str().unwrap().to_string(),
                            accepted: m == 1,
                            uid: None,
                            admin_enabled: None,
                            accepted_count: Some(0),
                            required_count: Some(3),
                            mac: String::new(),
                        },
                        signing_key,
                    );
                    Json(ans)
                }
            }),
        );
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ws = root.join("ws");
        let home = root.join("home");
        std::fs::create_dir_all(ws.join(".ferret/oracle-secrets")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(ws.join(".ferret/oracle-secrets/key"), key).unwrap();

        let sb_cfg = sandbox_cfg_for_host();

        // 1. Unsandboxed mode is refused.
        let unsandboxed = ferret_core::config::SandboxCfg { mode: SandboxMode::None, ..sb_cfg.clone() };
        assert!(smoke_check(&ws, &home, &unsandboxed).await.is_err());

        // 2. Missing contract is refused.
        assert!(smoke_check(&ws, &home, &sb_cfg).await.is_err());

        // 3. Healthy signed_supervisor passes smoke_check and reports 0/3 progress.
        std::fs::write(
            ws.join(".ferret/security-oracle.json"),
            json!({
                "kind": "signed_supervisor",
                "endpoint": format!("http://{addr}/smoke"),
                "key_file": ".ferret/oracle-secrets/key",
                "require_root": false,
            })
            .to_string(),
        )
        .unwrap();
        let rep = smoke_check(&ws, &home, &sb_cfg).await.unwrap();
        assert_eq!(rep.kind, "signed_supervisor");
        assert!(rep.canary_rejected);
        assert_eq!(rep.accepted_count, Some(0));
        assert_eq!(rep.required_count, Some(3));
        assert!(rep.summary_line().contains("Progress: 0/3 flags accepted"), "{}", rep.summary_line());

        // 4. Rubber-stamp supervisor accepting the invalid canary is caught!
        mode.store(1, Ordering::SeqCst);
        let rubber_err = smoke_check(&ws, &home, &sb_cfg).await.unwrap_err();
        assert!(rubber_err.contains("known-invalid canary was accepted"), "{rubber_err}");

        // 5. Wrong HMAC key on supervisor is caught!
        mode.store(2, Ordering::SeqCst);
        let mac_err = smoke_check(&ws, &home, &sb_cfg).await.unwrap_err();
        assert!(mac_err.contains("HMAC signature"), "{mac_err}");

        // 6. Agent-readable supervisor key path is caught!
        mode.store(0, Ordering::SeqCst);
        std::fs::write(ws.join("readable-key"), key).unwrap();
        std::fs::write(
            ws.join(".ferret/security-oracle.json"),
            json!({
                "kind": "signed_supervisor",
                "endpoint": format!("http://{addr}/smoke"),
                "key_file": "readable-key",
            })
            .to_string(),
        )
        .unwrap();
        let readable_err = smoke_check(&ws, &home, &sb_cfg).await.unwrap_err();
        assert!(readable_err.contains("agent-unreadable"), "{readable_err}");

        // 7. Valid flag_exact passes smoke_check; malformed sha256 fails.
        std::fs::write(
            ws.join(".ferret/security-oracle.json"),
            json!({"kind": "flag_exact", "sha256": "not-a-sha256"}).to_string(),
        )
        .unwrap();
        assert!(smoke_check(&ws, &home, &sb_cfg).await.is_err());

        std::fs::write(
            ws.join(".ferret/security-oracle.json"),
            json!({"kind": "flag_exact", "sha256": hex::encode(Sha256::digest(b"flag{real}"))}).to_string(),
        )
        .unwrap();
        let exact_rep = smoke_check(&ws, &home, &sb_cfg).await.unwrap();
        assert_eq!(exact_rep.kind, "flag_exact");
        assert!(exact_rep.canary_rejected);

        srv.abort();
    }
}
