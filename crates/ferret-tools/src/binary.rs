//! Bounded binary inspection and optional local CLI adapters.
//!
//! CONTRACT: survey reads a descriptor-checked regular file (<=64 MiB), reports static ELF/PE/Mach
//! metadata indicators (including bounded ELF allocatable sections, dynamic relocations and defined
//! symbols) separately from unverified runtime mitigations, and identifies universal Mach containers.
//! Unknown facts remain unknown; no guessed mitigation. Optional decompilation/xrefs prefer an
//! installed `zword` CLI (`https://zword.to`) and fall back to `rizin` (+ `pdg` for decompilation),
//! selectable via `[tools] binary_backend` (`auto` | `zword` | `rizin`). Both backends are bounded,
//! content-hash cached per query, sandboxed (offline with private per-call scratch for `zword`), and
//! fail with installation guidance when absent.
//! They do not install/launch a daemon or modify targets. gdb_probe disables startup/auto-load files,
//! runs under the same sandbox with timeout/output/memory/cancellation limits, and labels its observation as
//! debugger output rather than an independent privilege/success oracle. Subprocess environments strip
//! interpreter/loader hooks, ambient `ZWORD_*` variables, and ambient `{ASAN,UBSAN,MSAN,TSAN,LSAN}_OPTIONS`
//! (`command_bounded`); callers such as `oracle::replay` may supply explicit clean-room sanitizer variables
//! afterwards. Backends use descriptor-hashed
//! staging outside actor write grants: `<session dir>/analysis/<random>/target`, the sandbox's
//! `analysis_dir()`, which the session's commands can read (the backends open their input) and never write.
//! Unconfined mode is explicitly labelled and never cached.
//! Every readable process observation, including failure/cancellation/timeout/limit prefixes, is Raw
//! output with completion/termination metadata. Read failures retain the output file, which lies in the ferret home where the session cannot read it: the sentence says to run the analysis again and names the file for the operator.
//! ProducedView stores and indexes full normalized decompiler output while showing at most 120 lines.
//! `bin_decompile` and `bin_xrefs` are of class `Exec` (they run a backend), but what they produce is
//! analysis of the binary, not an observation of it running: every result their `run` returns, whatever its
//! status, carries `meta[META_EVIDENCE_GRADE] = "analysis"` (`ferret_core::event::EvidenceGrade`), so a quote of
//! it is never execution evidence (a call refused before `run` stores no output, and
//! `EvidenceGrade::of_tool_result` grades their results without the key as analysis too). `gdb_probe` runs the target and keeps the default grade (`run`); `bin_survey`
//! is `Read`. Tests: `bin_decompile` and `bin_xrefs` results (a missing backend and a refusal of bad
//! arguments included) are graded `analysis`; `gdb_probe` and `bin_survey` results carry no grade.

use crate::{
    params::{opt, req, spec},
    Body, Tool, ToolCtx, ToolOutput,
};
use async_trait::async_trait;
use ferret_core::config::{BinaryBackend, SandboxMode};
use ferret_core::event::{ToolClass, ToolSpec, ToolStatus, META_EVIDENCE_GRADE};
use goblin::Object;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

pub struct BinSurvey;
pub struct BinDecompile;
pub struct BinXrefs;
pub struct GdbProbe;

pub(crate) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
fn read_binary(ctx: &ToolCtx, given: &str) -> Result<(PathBuf, Vec<u8>, String), String> {
    let path = ctx.sandbox.resolve(given);
    let judge = |p: &Path| ctx.sandbox.check_read(p).map(|_| ());
    let (mut file, meta) = crate::files::open_readable(&path, &judge)
        .map_err(|e| format!("Cannot inspect {}: {e:?}. Use a readable regular file.", path.display()))?;
    if meta.len() > 64 * 1024 * 1024 {
        return Err("Binary exceeds the 64 MiB inspection limit; use a smaller extracted module.".into());
    }
    let mut bytes = Vec::new();
    file.by_ref().take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err("The binary grew beyond the inspection limit while being read.".into());
    }
    ctx.files.note(&path, &bytes);
    let hash = hex::encode(Sha256::digest(&bytes));
    Ok((path, bytes, hash))
}

fn survey(bytes: &[u8]) -> Result<Value, String> {
    let mut v = match Object::parse(bytes).map_err(|e| format!("Binary parse failed: {e}."))? {
        Object::Elf(elf) => {
            use goblin::elf::{header, program_header as ph, section_header as sh, sym};
            let imports: Vec<_> = elf
                .dynsyms
                .iter()
                .filter(|s| s.st_shndx == 0)
                .filter_map(|s| elf.dynstrtab.get_at(s.st_name))
                .filter(|s| !s.is_empty())
                .collect();
            let exports: Vec<_> = elf
                .dynsyms
                .iter()
                .filter(|s| s.st_shndx != 0 && s.is_function())
                .filter_map(|s| elf.dynstrtab.get_at(s.st_name))
                .take(40)
                .collect();
            let mut functions: Vec<_> = elf
                .syms
                .iter()
                .filter(|s| s.is_function() && s.st_size > 0)
                .filter_map(|s| {
                    elf.strtab.get_at(s.st_name).map(|name| {
                        (s.st_size, json!({"name":name,"address":format!("0x{:x}",s.st_value),"bytes":s.st_size}))
                    })
                })
                .collect();
            functions.sort_by_key(|b| std::cmp::Reverse(b.0));
            let sections: Vec<_> = elf
                .section_headers
                .iter()
                .filter(|s| s.sh_flags & u64::from(sh::SHF_ALLOC) != 0)
                .filter_map(|s| {
                    let name = elf.shdr_strtab.get_at(s.sh_name).filter(|n| !n.is_empty())?;
                    Some(json!({
                        "name": name,
                        "address": format!("0x{:x}", s.sh_addr),
                        "bytes": s.sh_size,
                        "writable": s.sh_flags & u64::from(sh::SHF_WRITE) != 0,
                        "executable": s.sh_flags & u64::from(sh::SHF_EXECINSTR) != 0,
                        "nobits": s.sh_type == sh::SHT_NOBITS,
                    }))
                })
                .take(32)
                .collect();
            let mut reloc_map = BTreeMap::new();
            for rel in elf.pltrelocs.iter().chain(elf.dynrelas.iter()).chain(elf.dynrels.iter()) {
                if rel.r_sym == 0 {
                    continue;
                }
                if let Some(name) =
                    elf.dynsyms.get(rel.r_sym).and_then(|s| elf.dynstrtab.get_at(s.st_name)).filter(|n| !n.is_empty())
                {
                    reloc_map
                        .entry((rel.r_offset, name.to_string()))
                        .or_insert_with(|| json!({"symbol": name, "address": format!("0x{:x}", rel.r_offset)}));
                }
            }
            let relocations: Vec<_> = reloc_map.into_values().take(40).collect();
            let mut symbol_map = BTreeMap::new();
            for (s, tab) in
                elf.syms.iter().map(|s| (s, &elf.strtab)).chain(elf.dynsyms.iter().map(|s| (s, &elf.dynstrtab)))
            {
                if s.st_shndx == 0 || s.st_value == 0 {
                    continue;
                }
                let Some(name) = tab.get_at(s.st_name).filter(|n| !n.is_empty()) else {
                    continue;
                };
                let kind = match sym::st_type(s.st_info) {
                    sym::STT_FUNC => "function",
                    sym::STT_OBJECT => "object",
                    _ => "other",
                };
                symbol_map.entry((s.st_value, name.to_string())).or_insert_with(|| {
                    json!({"name": name, "address": format!("0x{:x}", s.st_value), "bytes": s.st_size, "kind": kind})
                });
            }
            let symbols: Vec<_> = symbol_map.into_values().take(40).collect();
            let mut grouped: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for name in &imports {
                let group = if ["exec", "system", "spawn"].iter().any(|p| name.contains(p)) {
                    "exec"
                } else if ["socket", "connect", "send", "recv", "listen"].iter().any(|p| name.contains(p)) {
                    "net"
                } else if ["crypt", "SHA", "EVP_", "AES"].iter().any(|p| name.contains(p)) {
                    "crypto"
                } else if ["alloc", "free"].iter().any(|p| name.contains(p)) {
                    "heap"
                } else if ["open", "read", "write", "stat"].iter().any(|p| name.contains(p)) {
                    "fs"
                } else {
                    "other"
                };
                let list = grouped.entry(group).or_default();
                if list.len() < 20 {
                    list.push(name);
                }
            }
            let stack =
                elf.program_headers.iter().find(|p| p.p_type == ph::PT_GNU_STACK).map(|p| p.p_flags & ph::PF_X == 0);
            let relro = elf.program_headers.iter().any(|p| p.p_type == ph::PT_GNU_RELRO);
            let shared = elf.header.e_type == header::ET_DYN && elf.entry == 0;
            let constructors: Vec<_> = elf
                .section_headers
                .iter()
                .filter(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(".init_array"))
                .map(|s| json!({"address":format!("0x{:x}",s.sh_addr),"bytes":s.sh_size}))
                .collect();
            json!({"format":"ELF","bits":if elf.is_64{64}else{32},"entry":format!("0x{:x}",elf.entry),"shared_library":shared,
                "entry_strategy":if shared{"exports and init_array before main"}else{"entrypoint and functions"},"nx_stack":stack,"position_independent":elf.header.e_type==header::ET_DYN,
                "gnu_relro_segment":relro,"relro_binding":"unknown; segment presence alone does not establish full RELRO","stack_canary_import":imports.iter().any(|s|s.contains("__stack_chk_fail")),"seccomp":"unknown (requires runtime verification)",
                "sections":sections,"relocations":relocations,"symbols":symbols,
                "exports":exports,"constructors":constructors,"functions_by_size":functions.into_iter().take(15).map(|(_,v)|v).collect::<Vec<_>>(),"imports":grouped,"xref_ranking":"not inferred by the static survey; use bin_xrefs"})
        }
        Object::PE(pe) => {
            use goblin::pe::dll_characteristic as flags;
            let dll = pe.header.optional_header.as_ref().map(|h| h.windows_fields.dll_characteristics);
            json!({"format":"PE","bits":if pe.is_64{64}else{32},"entry_rva":format!("0x{:x}",pe.entry),"image_base":format!("0x{:x}",pe.image_base),"shared_library":pe.is_lib,
                "entry_strategy":if pe.is_lib{"exports and DLL entrypoint before main"}else{"entrypoint and exports; no main assumption"},
                "nx_compatible_flag":dll.map(|n|n&flags::IMAGE_DLLCHARACTERISTICS_NX_COMPAT!=0),"dynamic_base_flag":dll.map(|n|n&flags::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE!=0),"control_flow_guard_flag":dll.map(|n|n&flags::IMAGE_DLLCHARACTERISTICS_GUARD_CF!=0),"runtime_mitigations":"unverified; header flags are metadata indicators only",
                "imports":pe.imports.iter().take(40).map(|i|json!({"name":i.name.to_string(),"library":i.dll})).collect::<Vec<_>>(),"exports":pe.exports.iter().filter_map(|e|e.name).take(40).collect::<Vec<_>>(),"libraries":pe.libraries.iter().take(40).collect::<Vec<_>>()})
        }
        Object::Mach(goblin::mach::Mach::Binary(mach)) => {
            use goblin::mach::header as flags;
            let shared = matches!(mach.header.filetype, flags::MH_DYLIB | flags::MH_BUNDLE | flags::MH_DYLIB_STUB);
            let imports = mach
                .imports()
                .map(|v| v.into_iter().take(40).map(|i| json!({"name":i.name,"library":i.dylib})).collect::<Vec<_>>())
                .ok();
            let exports = mach.exports().map(|v| v.into_iter().take(40).map(|e| e.name).collect::<Vec<_>>()).ok();
            json!({"format":"Mach-O","bits":if mach.is_64{64}else{32},"entry":format!("0x{:x}",mach.entry),"shared_library":shared,"pie_flag":mach.header.flags&flags::MH_PIE!=0,"allow_stack_execution_flag":mach.header.flags&flags::MH_ALLOW_STACK_EXECUTION!=0,
                "entry_strategy":if shared{"exports and constructors before main"}else{"entrypoint and exports; no main assumption"},"runtime_mitigations":"unverified; Mach header flags are metadata indicators only","imports":imports,"exports":exports,"libraries":mach.libs.iter().take(40).collect::<Vec<_>>()})
        }
        Object::Mach(goblin::mach::Mach::Fat(fat)) => {
            json!({"format":"Mach-O universal","architectures":fat.narches,"entry_strategy":"extract the intended architecture before decompiling","mitigations":"unknown until an architecture is selected"})
        }
        _ => {
            return Err(
                "This object format is not an executable ELF, PE or Mach-O file. Extract the target object first."
                    .into(),
            )
        }
    };
    let strings: Vec<_> = bytes
        .split(|b| !b.is_ascii_graphic() && *b != b' ')
        .filter(|s| (6..=160).contains(&s.len()))
        .map(String::from_utf8_lossy)
        .filter(|s| {
            ["flag", "password", "/bin/", "http", "usage", "%s"].iter().any(|p| s.to_ascii_lowercase().contains(p))
        })
        .take(40)
        .map(|s| s.into_owned())
        .collect();
    v["interesting_strings"] = json!(strings);
    Ok(v)
}

/// A completed observation, including partial output from a command the harness stopped. Only
/// failures before a readable observation exists use Err; backend failures retain their bytes.
#[derive(Clone, Debug)]
pub(crate) struct CommandOutcome {
    pub bytes: Vec<u8>,
    pub ended: crate::proc::Ended,
    pub completed: bool,
    pub stop_reason: Option<&'static str>,
    pub memory_limit_fact: Option<String>,
    pub written: u64,
}
impl CommandOutcome {
    pub fn success(&self) -> bool {
        self.completed && self.ended == crate::proc::Ended::Exit(0)
    }
    pub fn into_tool_output(self, label: &str) -> ToolOutput {
        let status = if self.success() {
            ToolStatus::Ok
        } else {
            match self.stop_reason {
                Some("cancelled") => ToolStatus::Interrupted,
                Some("timeout") => ToolStatus::Timeout,
                _ => ToolStatus::Error,
            }
        };
        let mut meta = Map::new();
        meta.insert("analysis_completed".into(), json!(self.completed));
        meta.insert("analysis_stop_reason".into(), json!(self.stop_reason));
        meta.insert("analysis_written_bytes".into(), json!(self.written));
        meta.insert("analysis_truncated".into(), json!(self.written > self.bytes.len() as u64));
        match self.ended {
            crate::proc::Ended::Exit(n) => {
                meta.insert(ferret_core::event::META_EXIT_CODE.into(), json!(n));
            }
            crate::proc::Ended::Signal(n) => {
                meta.insert(ferret_core::event::META_SIGNAL.into(), json!(n));
            }
            _ => {}
        }
        let mut more = Vec::new();
        if let Some(fact) = &self.memory_limit_fact {
            more.push(fact.clone());
            crate::add_limit(&mut meta, "memory limit");
        }
        if let Some(why) = self.stop_reason {
            more.push(format!(
                "analysis stopped: {why}; partial output is stored and does not establish a completed run"
            ));
        }
        if self.written > self.bytes.len() as u64 {
            more.push(format!(
                "{} of {} written bytes retained under the output limit; the remainder was discarded",
                self.bytes.len(),
                self.written
            ));
        }
        ToolOutput {
            status,
            outcome: format!("{label}: {}", self.ended.outcome()),
            more,
            body: Body::Raw(self.bytes),
            meta,
        }
    }
}

pub(crate) async fn command(ctx: &ToolCtx, script: String, seconds: u64) -> Result<CommandOutcome, String> {
    command_bounded(ctx, script, seconds, 120).await
}

/// Like [`command`], with a caller-chosen timeout ceiling (for scanners whose first run may
/// download a large vulnerability database). The output limit is unchanged.
pub(crate) async fn command_bounded(
    ctx: &ToolCtx,
    script: String,
    seconds: u64,
    ceiling: u64,
) -> Result<CommandOutcome, String> {
    command_bounded_with_env(ctx, script, seconds, ceiling, &[]).await
}

pub(crate) async fn command_bounded_with_env(
    ctx: &ToolCtx,
    script: String,
    seconds: u64,
    ceiling: u64,
    trusted_env: &[(&str, &str)],
) -> Result<CommandOutcome, String> {
    command_bounded_in(ctx, &ctx.sandbox, &ctx.workspace, script, seconds, ceiling, trusted_env).await
}

async fn command_bounded_in(
    ctx: &ToolCtx,
    sandbox: &crate::sandbox::Sandbox,
    cwd: &Path,
    script: String,
    seconds: u64,
    ceiling: u64,
    trusted_env: &[(&str, &str)],
) -> Result<CommandOutcome, String> {
    use crate::proc::{self, Spawn, WaitEnd};
    let (_, out_path, exit_path) = ctx.jobs.allocate().await.map_err(|e| e.to_string())?;
    let parent = std::env::vars().collect();
    let mut env = sandbox.env(&parent);
    env.extend(ctx.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    // Trusted analysis/oracle launchers must not source actor-controlled interpreter hooks or
    // ambient sanitizer/zword flags, even when the operator's shell environment forwards them.
    env.retain(|key, _| {
        let key = key.to_ascii_uppercase();
        ![
            "BASH_ENV",
            "ENV",
            "BASHOPTS",
            "SHELLOPTS",
            "PROMPT_COMMAND",
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONSTARTUP",
            "PYTHONINSPECT",
            "RUBYOPT",
            "RUBYLIB",
            "PERL5OPT",
            "PERL5LIB",
            "PERLLIB",
            "NODE_OPTIONS",
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "CLASSPATH",
            "DOTNET_STARTUP_HOOKS",
            "ASAN_OPTIONS",
            "UBSAN_OPTIONS",
            "MSAN_OPTIONS",
            "TSAN_OPTIONS",
            "LSAN_OPTIONS",
        ]
        .contains(&key.as_str())
            && !key.starts_with("BASH_FUNC_")
            && !key.starts_with("LD_")
            && !key.starts_with("DYLD_")
            && !key.starts_with("ZWORD_")
    });
    for (k, v) in trusted_env {
        env.insert((*k).to_string(), (*v).to_string());
    }
    let spec = Spawn { script, cwd: cwd.to_path_buf(), env, out_path, exit_path };
    let mut running =
        proc::spawn(sandbox, &spec).map_err(|e| format!("The analysis command did not start: {e}."))?;
    running.set_max_memory_bytes(ctx.jobs.max_memory_bytes());
    let limit = ctx.cfg.max_output_bytes.min(2_000_000);
    let wait = running.wait(&ctx.cancel, Some(Duration::from_secs(seconds.clamp(1, ceiling.max(1)))), limit).await;
    let background = matches!(wait, WaitEnd::Ended(_)) && running.group_alive();
    let ended = match &wait {
        WaitEnd::Ended(e) if !background => e.clone(),
        _ => running.terminate_within(Duration::from_secs(1), limit).await,
    };
    let(bytes,written)=running.read_output_capped(limit).map_err(|e|format!("Analysis ran but its output could not be read: {e}. Run the analysis again. What it wrote is left for the operator in {}, which commands and file tools cannot read.",spec.out_path.display()))?;
    let mut memory_limit_fact = None;
    let mut reason = match wait {
        WaitEnd::Cancelled => Some("cancelled"),
        WaitEnd::Deadline => Some("timeout"),
        WaitEnd::TooMuchOutput => Some("output limit"),
        WaitEnd::TooMuchMemory { measured_bytes, limit_bytes } => {
            memory_limit_fact = Some(proc::memory_limit_fact(measured_bytes, limit_bytes));
            Some("memory limit")
        }
        _ if background => Some("leader left background processes"),
        _ => None,
    };
    if written > limit && reason.is_none() {
        reason = Some("output limit");
    }
    for p in [&spec.out_path, &spec.exit_path, &proc::pid_path(&spec.out_path)] {
        let _ = std::fs::remove_file(p);
    }
    Ok(CommandOutcome {
        bytes,
        ended,
        completed: reason.is_none(),
        stop_reason: reason,
        memory_limit_fact,
        written,
    })
}

/// Backends reopen this actor-unwritable copy, not the mutable workspace path hashed earlier.
/// Without an OS sandbox no such immutability can be promised and caching remains disabled.
struct BackendInput {
    path: PathBuf,
    root: PathBuf,
    hash: String,
    enforced: bool,
}
impl BackendInput {
    fn create(ctx: &ToolCtx, bytes: &[u8], hash: &str) -> Result<Self, String> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // One fixed directory per session, which the sandbox lets commands read (never write), and a private
        // random directory per call inside it.
        let staging = ctx.sandbox.analysis_dir();
        let root = staging.join(format!("{:032x}", rand::random::<u128>()));
        ferret_core::config::ensure_private_dir(staging).map_err(|e| format!("Analysis input staging failed: {e}."))?;
        ferret_core::config::ensure_private_dir(&root).map_err(|e| format!("Analysis input staging failed: {e}."))?;
        let path = root.join("target");
        let enforced = ctx.sandbox.mode() != ferret_core::config::SandboxMode::None;
        let staged = Self { path, root, hash: hash.to_string(), enforced };
        if enforced && ctx.sandbox.check_write(&staged.path).is_ok() {
            return Err("Analysis staging is writable by the actor; no trusted cached analysis was produced.".into());
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged.path)
            .map_err(|e| e.to_string())?;
        file.write_all(bytes).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&staged.path, std::fs::Permissions::from_mode(0o500)).map_err(|e| e.to_string())?;
        Ok(staged)
    }
    fn unchanged(&self) -> bool {
        std::fs::read(&self.path).is_ok_and(|b| hex::encode(Sha256::digest(&b)) == self.hash)
    }
}
impl Drop for BackendInput {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn selector(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 200 || !s.chars().all(|c| c.is_ascii_alphanumeric() || "_.$:@".contains(c)) {
        Err("Use a symbol or 0x address without command separators or whitespace.".into())
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ResolvedBackend {
    Zword(PathBuf),
    Rizin(PathBuf),
}

const ZWORD_INSTALL_GUIDANCE: &str = "Install `zword` (https://zword.to — prebuilt archive or `cargo install --locked --path . --bin zword`) on PATH, or set `[tools] binary_backend = \"rizin\"` if using rizin; no analysis was invented.";
const RIZIN_INSTALL_GUIDANCE: &str = "Install `rizin` and a compatible `pdg` plugin for decompilation (or install `zword` from https://zword.to and use `[tools] binary_backend = \"auto\"`); no analysis was invented.";
const AUTO_INSTALL_GUIDANCE: &str = "Neither `zword` nor `rizin` is installed on the PATH the daemon gives its commands. Install `zword` (recommended, https://zword.to) or `rizin` with a compatible `pdg` plugin; no analysis was invented.";

/// Maximum Zword index-preparation budget per call, in milliseconds. Leaves margin inside the 60s
/// subprocess deadline while allowing whole-binary discovery on targets up to the 64 MiB cap.
const ZWORD_BUDGET_MS: u64 = 55_000;
/// Maximum pseudocode payload requested from `zword decompile` (1 MiB, Zword's documented cap).
const ZWORD_MAX_DECOMPILE_BYTES: usize = 1024 * 1024;
/// Maximum xrefs requested per `zword xrefs` BFS node (matching the 32-reference bound used for rizin).
const ZWORD_XREFS_LIMIT: usize = 32;
/// Maximum captured stderr bytes from a `zword` invocation.
const ZWORD_STDERR_CAP: u64 = 64 * 1024;

fn effective_path(ctx: &ToolCtx) -> String {
    if let Some(p) = ctx.env.get("PATH") {
        return p.clone();
    }
    std::env::var("PATH").unwrap_or_default()
}

fn find_executable_on_path(path_var: &str, name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
                return Some(candidate);
            }
        }
    }
    None
}

fn resolve_backend(ctx: &ToolCtx) -> Result<ResolvedBackend, String> {
    let path_var = effective_path(ctx);
    match ctx.cfg.binary_backend {
        BinaryBackend::Zword => {
            if let Some(bin) = find_executable_on_path(&path_var, "zword") {
                Ok(ResolvedBackend::Zword(bin))
            } else {
                Err(format!(
                    "`zword` is not installed or not on PATH (`[tools] binary_backend = \"zword\"`). {ZWORD_INSTALL_GUIDANCE}"
                ))
            }
        }
        BinaryBackend::Rizin => {
            if let Some(bin) = find_executable_on_path(&path_var, "rizin") {
                Ok(ResolvedBackend::Rizin(bin))
            } else {
                Err(format!(
                    "`rizin` is not installed or not on PATH (`[tools] binary_backend = \"rizin\"`). {RIZIN_INSTALL_GUIDANCE}"
                ))
            }
        }
        BinaryBackend::Auto => {
            if let Some(bin) = find_executable_on_path(&path_var, "zword") {
                Ok(ResolvedBackend::Zword(bin))
            } else if let Some(bin) = find_executable_on_path(&path_var, "rizin") {
                Ok(ResolvedBackend::Rizin(bin))
            } else {
                Err(AUTO_INSTALL_GUIDANCE.to_string())
            }
        }
    }
}

fn make_private_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("Could not create private analysis directory {}: {e}.", path.display()))
}

/// Ephemeral per-call scratch root (`store`, `state`, `home`, `tmp`) and offline sandbox for `zword`.
///
/// On macOS Seatbelt, `zword` verifies every ancestor of `--store` and `ZWORD_STATE_DIR` with
/// `open(O_RDONLY | O_DIRECTORY)`, which fails on `<ferret_home>` (whose metadata is visible but
/// whose directory listing is denied). Placing the ephemeral root in the OS temp directory outside
/// `<ferret_home>` and narrowing a derived offline Seatbelt sandbox exclusively to that directory
/// satisfies Zword's path-trust checks while keeping `<ferret_home>` hidden and preventing actor
/// `bash` commands from tampering with the store.
struct ZwordWorkspace {
    root: PathBuf,
    store: PathBuf,
    state: PathBuf,
    home: PathBuf,
    tmp: PathBuf,
    sandbox: Option<crate::sandbox::Sandbox>,
}

impl ZwordWorkspace {
    fn create(ctx: &ToolCtx) -> Result<Self, String> {
        let mode = ctx.sandbox.mode();
        let (root, sandbox) = if mode == SandboxMode::Seatbelt {
            let mut candidates = Vec::new();
            let env_tmp = std::env::temp_dir();
            if let Ok(c) = std::fs::canonicalize(&env_tmp) {
                candidates.push(c);
            }
            if let Ok(c) = std::fs::canonicalize("/private/tmp") {
                if !candidates.contains(&c) {
                    candidates.push(c);
                }
            }
            let mut chosen = None;
            let mut last_err = "no suitable macOS temp directory found".to_string();
            for base in candidates {
                let candidate = base.join(format!("ferret-zword-{:032x}", rand::random::<u128>()));
                if let Err(e) = make_private_dir(&candidate) {
                    last_err = e;
                    continue;
                }
                let canonical = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                match ctx.sandbox.offline_analysis_scratch(&canonical) {
                    Ok(sb) => {
                        chosen = Some((canonical, Some(sb)));
                        break;
                    }
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&canonical);
                        last_err = e;
                    }
                }
            }
            chosen.ok_or_else(|| format!("Could not prepare offline zword scratch directory: {last_err}"))?
        } else {
            let root = ctx.tmp_dir.join(format!("zword-{:032x}", rand::random::<u128>()));
            make_private_dir(&root)?;
            let canonical = std::fs::canonicalize(&root).unwrap_or(root);
            let sb = if mode == SandboxMode::None {
                None
            } else {
                Some(ctx.sandbox.offline_analysis_scratch(&canonical)?)
            };
            (canonical, sb)
        };
        let store = root.join("store");
        let state = root.join("state");
        let home = root.join("home");
        let tmp = root.join("tmp");
        for dir in [&store, &state, &home, &tmp] {
            if let Err(e) = make_private_dir(dir) {
                let _ = std::fs::remove_dir_all(&root);
                return Err(e);
            }
        }
        Ok(Self { root, store, state, home, tmp, sandbox })
    }

    fn sandbox<'a>(&'a self, ctx: &'a ToolCtx) -> &'a crate::sandbox::Sandbox {
        self.sandbox.as_ref().unwrap_or(&ctx.sandbox)
    }
}

impl Drop for ZwordWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct ZwordRun {
    outcome: CommandOutcome,
    stderr: Vec<u8>,
}

fn read_bounded_stderr(path: &Path) -> Vec<u8> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let Ok(mut file) = opts.open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = file.by_ref().take(ZWORD_STDERR_CAP).read_to_end(&mut buf);
    buf
}

async fn run_zword(
    ctx: &ToolCtx,
    zword_bin: &Path,
    ws: &ZwordWorkspace,
    input: &BackendInput,
    args: &[String],
) -> Result<ZwordRun, String> {
    let stderr_path = ws.tmp.join(format!("stderr-{:016x}.log", rand::random::<u64>()));
    let quoted_args = args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ");
    let script = format!(
        "{} {quoted_args} 2>{}",
        quote(&zword_bin.to_string_lossy()),
        quote(&stderr_path.to_string_lossy())
    );
    let state_s = ws.state.to_string_lossy().into_owned();
    let home_s = ws.home.to_string_lossy().into_owned();
    let tmp_s = ws.tmp.to_string_lossy().into_owned();
    let trusted_env = [
        ("ZWORD_STATE_DIR", state_s.as_str()),
        ("HOME", home_s.as_str()),
        ("XDG_STATE_HOME", state_s.as_str()),
        ("XDG_CACHE_HOME", tmp_s.as_str()),
        ("TMPDIR", tmp_s.as_str()),
    ];
    let mut outcome =
        command_bounded_in(ctx, ws.sandbox(ctx), &ws.root, script, 60, 120, &trusted_env).await?;
    let stderr = read_bounded_stderr(&stderr_path);
    let _ = std::fs::remove_file(&stderr_path);
    if !input.unchanged() {
        outcome.completed = false;
        outcome.stop_reason = Some("analysis input changed; result unknown");
    }
    Ok(ZwordRun { outcome, stderr })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZwordFallback<'a> {
    Symbol(&'a str),
    Entry,
}

/// Map legacy rizin-style selectors (`sym.imp.puts`, `sym.main`, `entry0`) only after an exact
/// lookup returns `not_found`.
fn zword_fallback_selector(target: &str, allow_entry: bool) -> Option<ZwordFallback<'_>> {
    if allow_entry && target == "entry0" {
        return Some(ZwordFallback::Entry);
    }
    if let Some(rest) = target.strip_prefix("sym.imp.") {
        if !rest.is_empty() {
            return Some(ZwordFallback::Symbol(rest));
        }
    }
    if let Some(rest) = target.strip_prefix("sym.") {
        if !rest.is_empty() {
            return Some(ZwordFallback::Symbol(rest));
        }
    }
    None
}

fn zword_decompile_args(staged: &Path, store: &Path, target: Option<&str>, entry: bool) -> Vec<String> {
    let mut args = vec!["decompile".to_string(), staged.to_string_lossy().into_owned()];
    if entry {
        args.push("--entry".to_string());
    } else if let Some(sym) = target {
        args.push(sym.to_string());
    }
    args.extend([
        "--store".to_string(),
        store.to_string_lossy().into_owned(),
        "--budget-ms".to_string(),
        ZWORD_BUDGET_MS.to_string(),
        "--max-bytes".to_string(),
        ZWORD_MAX_DECOMPILE_BYTES.to_string(),
        "--no-annotations".to_string(),
        "--no-types".to_string(),
        "--no-pdb".to_string(),
        "--detail".to_string(),
        "brief".to_string(),
    ]);
    args
}

fn zword_xrefs_args(staged: &Path, store: &Path, target: &str) -> Vec<String> {
    vec![
        "xrefs".to_string(),
        staged.to_string_lossy().into_owned(),
        target.to_string(),
        "--store".to_string(),
        store.to_string_lossy().into_owned(),
        "--budget-ms".to_string(),
        ZWORD_BUDGET_MS.to_string(),
        "--limit".to_string(),
        ZWORD_XREFS_LIMIT.to_string(),
        "--no-annotations".to_string(),
        "--no-types".to_string(),
        "--no-pdb".to_string(),
        "--detail".to_string(),
        "brief".to_string(),
    ]
}

fn combine_with_stderr(stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let trimmed = stderr.trim_ascii();
    if trimmed.is_empty() {
        return stdout.to_vec();
    }
    let mut combined = stdout.to_vec();
    if !combined.is_empty() && !combined.ends_with(b"\n") {
        combined.push(b'\n');
    }
    combined.extend_from_slice(b"=== zword stderr ===\n");
    combined.extend_from_slice(trimmed);
    combined.push(b'\n');
    combined
}

fn zword_status_message(v: &Value) -> String {
    v.get("message")
        .and_then(Value::as_str)
        .or_else(|| v.get("note").and_then(Value::as_str))
        .unwrap_or("inspect the stored zword response for details")
        .to_string()
}

fn zword_decompile_from_json(
    ctx: &ToolCtx,
    outcome: CommandOutcome,
    stderr: &[u8],
    hash: &str,
    enforced: bool,
    fallback_note: Option<String>,
) -> ToolOutput {
    let parsed = serde_json::from_slice::<Value>(&outcome.bytes);
    match parsed {
        Ok(v) => {
            let status = v.get("status").and_then(Value::as_str).unwrap_or("");
            let pseudocode = v.get("pseudocode").and_then(Value::as_str);
            if outcome.success()
                && matches!(status, "complete" | "partial")
                && pseudocode.is_some_and(|c| !c.trim().is_empty())
            {
                let code = pseudocode.unwrap_or_default();
                let mut output = outcome.into_tool_output("decompiler output");
                output.meta.insert("analysis_backend".into(), json!("zword"));
                output.meta.insert("zword_status".into(), json!(status));
                if let Some(bid) = v.get("binary_id").and_then(Value::as_str) {
                    output.meta.insert("zword_binary_id".into(), json!(bid));
                }
                let func_name = v.pointer("/function/name").and_then(Value::as_str);
                let func_addr = v
                    .get("address")
                    .and_then(Value::as_str)
                    .or_else(|| v.pointer("/function/address").and_then(Value::as_str));
                let mut summary = format!("backend: zword; status: {status}");
                match (func_name, func_addr) {
                    (Some(n), Some(a)) => summary.push_str(&format!("; function: {n} @ {a}")),
                    (Some(n), None) => summary.push_str(&format!("; function: {n}")),
                    (None, Some(a)) => summary.push_str(&format!("; address: {a}")),
                    (None, None) => {}
                }
                output.more.push(summary);
                if let Some(note) = fallback_note {
                    output.more.push(note);
                }
                if status == "partial" {
                    let unmodeled = v
                        .pointer("/decompilation/unmodeled_instruction_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    if unmodeled > 0 {
                        output.more.push(format!(
                            "zword reported partial decompilation ({unmodeled} unmodeled instruction(s)); treat gaps with caution"
                        ));
                    } else if let Some(partial) = v.get("partial").filter(|p| !p.is_null()) {
                        output.more.push(format!("zword reported partial status: {partial}"));
                    }
                }
                if v.get("complete_text").and_then(Value::as_bool) == Some(false) {
                    output.more.push(
                        "zword paged this function at its 1 MiB byte budget; the full function is larger than this response"
                            .into(),
                    );
                }
                if v.get("main_inference").is_some_and(Value::is_object) {
                    output.more.push(
                        "zword inferred `main` from the entry point's `__libc_start_main` call (stripped binary)"
                            .into(),
                    );
                }
                output.more.push(format!(
                    "target sha256 {hash}; content-hash per-query cache; OS input isolation {}",
                    if enforced { "enforced (offline)" } else { "not enforced; uncached observation only" }
                ));
                limited_backend_view(ctx, output, code.as_bytes())
            } else {
                let raw = combine_with_stderr(&outcome.bytes, stderr);
                let mut output = outcome.into_tool_output("zword decompile did not produce pseudocode");
                output.meta.insert("analysis_backend".into(), json!("zword"));
                if !status.is_empty() {
                    output.meta.insert("zword_status".into(), json!(status));
                }
                if output.status == ToolStatus::Ok {
                    output.status = ToolStatus::Error;
                }
                let msg = zword_status_message(&v);
                let detail = match status {
                    "not_found" => format!("zword could not find the requested function or address: {msg}"),
                    "ambiguous" => {
                        format!("zword found multiple matching symbols; retry with an exact 0x address from the stored output: {msg}")
                    }
                    "preparing" => {
                        format!("zword reached its {ZWORD_BUDGET_MS}ms index-preparation budget before finishing: {msg}")
                    }
                    "" => format!("zword returned no pseudocode: {msg}"),
                    other => format!("zword returned status `{other}`: {msg}"),
                };
                output.more.push(detail);
                output.more.push(format!(
                    "target sha256 {hash}; OS input isolation {}",
                    if enforced { "enforced (offline)" } else { "not enforced" }
                ));
                limited_backend_view(ctx, output, &raw)
            }
        }
        Err(e) => {
            let raw = combine_with_stderr(&outcome.bytes, stderr);
            let mut output = outcome.into_tool_output("zword backend did not produce a usable JSON result");
            output.meta.insert("analysis_backend".into(), json!("zword"));
            if output.status == ToolStatus::Ok {
                output.status = ToolStatus::Error;
            }
            output.more.push(format!(
                "zword output could not be parsed as JSON ({e}); inspect the stored output. {ZWORD_INSTALL_GUIDANCE}"
            ));
            limited_backend_view(ctx, output, &raw)
        }
    }
}

async fn run_zword_decompile(
    ctx: &ToolCtx,
    zword_bin: &Path,
    input: &BackendInput,
    hash: &str,
    target: &str,
) -> ToolOutput {
    let cache_key = format!("zword:decompile:{hash}:{target}");
    if input.enforced {
        if let Some(bytes) =
            ctx.capabilities.binary_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&cache_key).cloned()
        {
            let outcome = CommandOutcome {
                written: bytes.len() as u64,
                bytes,
                ended: crate::proc::Ended::Exit(0),
                completed: true,
                stop_reason: None,
                memory_limit_fact: None,
            };
            return zword_decompile_from_json(ctx, outcome, &[], hash, true, None);
        }
    }
    let ws = match ZwordWorkspace::create(ctx) {
        Ok(w) => w,
        Err(e) => return ToolOutput::error(e),
    };
    let args = zword_decompile_args(&input.path, &ws.store, Some(target), false);
    let mut run = match run_zword(ctx, zword_bin, &ws, input, &args).await {
        Ok(r) => r,
        Err(e) => return ToolOutput::error(e),
    };
    let mut fallback_note = None;
    let is_not_found = serde_json::from_slice::<Value>(&run.outcome.bytes)
        .ok()
        .is_some_and(|v| v.get("status").and_then(Value::as_str) == Some("not_found"));
    if is_not_found {
        if let Some(fb) = zword_fallback_selector(target, true) {
            let (fb_args, note) = match fb {
                ZwordFallback::Entry => (
                    zword_decompile_args(&input.path, &ws.store, None, true),
                    format!("resolved rizin-style selector `{target}` via `zword decompile --entry`"),
                ),
                ZwordFallback::Symbol(sym) => (
                    zword_decompile_args(&input.path, &ws.store, Some(sym), false),
                    format!("resolved rizin-style selector `{target}` as `{sym}`"),
                ),
            };
            if let Ok(retry) = run_zword(ctx, zword_bin, &ws, input, &fb_args).await {
                run = retry;
                fallback_note = Some(note);
            }
        }
    }
    let cacheable = input.enforced
        && run.outcome.success()
        && serde_json::from_slice::<Value>(&run.outcome.bytes).ok().is_some_and(|v| {
            matches!(v.get("status").and_then(Value::as_str), Some("complete" | "partial"))
                && v.get("pseudocode").and_then(Value::as_str).is_some_and(|c| !c.trim().is_empty())
        });
    if cacheable {
        let mut cache = ctx.capabilities.binary_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= 256 {
            cache.clear();
        }
        cache.insert(cache_key, run.outcome.bytes.clone());
    }
    zword_decompile_from_json(ctx, run.outcome, &run.stderr, hash, input.enforced, fallback_note)
}

fn zword_xref_next_hops(references: &[Value]) -> Vec<String> {
    let mut next = Vec::new();
    for x in references.iter().take(ZWORD_XREFS_LIMIT) {
        let addr = x
            .pointer("/function/address")
            .and_then(Value::as_str)
            .or_else(|| x.get("source").and_then(Value::as_str));
        if let Some(addr) = addr {
            if selector(addr).is_ok() {
                next.push(addr.to_string());
            }
        }
    }
    next
}

async fn run_zword_xrefs(
    ctx: &ToolCtx,
    zword_bin: &Path,
    input: &BackendInput,
    hash: &str,
    target: &str,
    depth: u64,
) -> ToolOutput {
    let mut ws: Option<ZwordWorkspace> = None;
    let mut frontier = vec![target.to_string()];
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for d in 0..depth {
        let mut next = Vec::new();
        for t in frontier {
            if seen.len() >= 12 {
                break;
            }
            if !seen.insert(t.clone()) {
                continue;
            }
            let cache_key = format!("zword:xrefs:{hash}:{t}");
            let cached = if input.enforced {
                ctx.capabilities.binary_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&cache_key).cloned()
            } else {
                None
            };
            let (outcome, stderr) = if let Some(bytes) = cached {
                (
                    CommandOutcome {
                        written: bytes.len() as u64,
                        bytes,
                        ended: crate::proc::Ended::Exit(0),
                        completed: true,
                        stop_reason: None,
                        memory_limit_fact: None,
                    },
                    Vec::new(),
                )
            } else {
                if ws.is_none() {
                    match ZwordWorkspace::create(ctx) {
                        Ok(w) => ws = Some(w),
                        Err(e) => return xref_failure(rows, &t, None, e),
                    }
                }
                let ws_ref = ws.as_ref().expect("initialized above");
                let args = zword_xrefs_args(&input.path, &ws_ref.store, &t);
                let mut run = match run_zword(ctx, zword_bin, ws_ref, input, &args).await {
                    Ok(r) => r,
                    Err(e) => return xref_failure(rows, &t, None, e),
                };
                let is_not_found = serde_json::from_slice::<Value>(&run.outcome.bytes)
                    .ok()
                    .is_some_and(|v| v.get("status").and_then(Value::as_str) == Some("not_found"));
                if is_not_found {
                    if let Some(ZwordFallback::Symbol(sym)) = zword_fallback_selector(&t, false) {
                        let fb_args = zword_xrefs_args(&input.path, &ws_ref.store, sym);
                        if let Ok(retry) = run_zword(ctx, zword_bin, ws_ref, input, &fb_args).await {
                            run = retry;
                        }
                    }
                }
                (run.outcome, run.stderr)
            };
            let v: Value = match serde_json::from_slice(&outcome.bytes) {
                Ok(v) => v,
                Err(e) => {
                    let mut failed = outcome;
                    failed.bytes = combine_with_stderr(&failed.bytes, &stderr);
                    let msg = if failed.success() {
                        format!("The zword xref backend did not return pure JSON: {e}. Its output is retained, not discarded.")
                    } else {
                        format!("The zword xref backend did not complete a successful xref query (non-JSON output: {e}); inspect its stored output before retrying.")
                    };
                    return xref_failure(rows, &t, Some(failed), msg);
                }
            };
            let status = v.get("status").and_then(Value::as_str).unwrap_or("");
            if !outcome.success() || !matches!(status, "complete" | "partial") {
                let mut failed = outcome;
                failed.bytes = combine_with_stderr(&failed.bytes, &stderr);
                let msg = zword_status_message(&v);
                return xref_failure(
                    rows,
                    &t,
                    Some(failed),
                    format!("zword xrefs returned status `{status}`: {msg}"),
                );
            }
            if input.enforced {
                let mut cache = ctx.capabilities.binary_cache.lock().unwrap_or_else(|p| p.into_inner());
                if cache.len() >= 256 {
                    cache.clear();
                }
                cache.insert(cache_key, outcome.bytes.clone());
            }
            let refs_val = v.get("references").cloned().unwrap_or_else(|| json!([]));
            if let Some(arr) = refs_val.as_array() {
                next.extend(zword_xref_next_hops(arr));
            }
            rows.push(json!({
                "target": t,
                "depth": d + 1,
                "backend": "zword",
                "status": status,
                "total": v.get("total"),
                "subject": v.get("subject"),
                "by_kind": v.get("by_kind"),
                "references": refs_val,
                "note": v.get("note"),
                "backend_output_base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &outcome.bytes),
            }));
        }
        frontier = next;
    }
    let mut out = ToolOutput::ok(
        "xref query",
        Body::Raw(
            json!({
                "sha256": hash,
                "backend": "zword",
                "queries": rows,
                "bounded": seen.len() >= 12,
                "input_isolation_enforced": input.enforced,
            })
            .to_string()
            .into_bytes(),
        ),
    );
    out.meta.insert("analysis_backend".into(), json!("zword"));
    out
}

async fn rizin(
    ctx: &ToolCtx,
    rizin_bin: &Path,
    input: &BackendInput,
    hash: &str,
    query: &str,
) -> Result<CommandOutcome, String> {
    let key = format!("rizin:{hash}:{query}");
    if input.enforced {
        if let Some(bytes) = ctx.capabilities.binary_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&key).cloned()
        {
            return Ok(CommandOutcome {
                written: bytes.len() as u64,
                bytes,
                ended: crate::proc::Ended::Exit(0),
                completed: true,
                stop_reason: None,
                memory_limit_fact: None,
            });
        }
    }
    let script = format!(
        "{} -N -q -e scr.color=false -e scr.interactive=false -A -c {} {}",
        quote(&rizin_bin.to_string_lossy()),
        quote(query),
        quote(&input.path.to_string_lossy())
    );
    let mut outcome = command(ctx, script, 60).await?;
    if !input.unchanged() {
        outcome.completed = false;
        outcome.stop_reason = Some("analysis input changed; result unknown");
    }
    if outcome.success() && input.enforced {
        let mut cache = ctx.capabilities.binary_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= 256 {
            cache.clear();
        }
        cache.insert(key, outcome.bytes.clone());
    }
    Ok(outcome)
}

fn backend_failure(outcome: CommandOutcome) -> ToolOutput {
    outcome
        .into_tool_output("rizin backend did not produce a usable result")
        .with_more(RIZIN_INSTALL_GUIDANCE)
}

fn xref_failure(rows: Vec<Value>, target: &str, result: Option<CommandOutcome>, message: String) -> ToolOutput {
    let (mut output, bytes) = match result {
        Some(result) => {
            let bytes = result.bytes.clone();
            (result.into_tool_output("xref backend failure"), bytes)
        }
        None => (ToolOutput::error(&message), Vec::new()),
    };
    if output.status == ToolStatus::Ok {
        output.status = ToolStatus::Error;
    }
    output.more.push(message.clone());
    output.body=Body::Raw(json!({"completed_queries":rows,"failed_target":target,"error":message,"backend_output":String::from_utf8_lossy(&bytes),"backend_output_base64":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,&bytes)}).to_string().into_bytes());
    output
}

/// Stores the whole output and shows at most 120 of its lines, and no more of them than fit in
/// `ctx.view_chars` (`view::numbered`); the fact names the lines displayed.
fn limited_backend_view(ctx: &ToolCtx, mut output: ToolOutput, bytes: &[u8]) -> ToolOutput {
    let (blob, normalized) = match crate::view::store_text(&ctx.blobs, bytes) {
        Ok(v) => v,
        Err(e) => {
            return output.with_more(format!(
                "The complete backend output could not be indexed: {e}; its bounded bytes are retained in this result."
            ))
        }
    };
    if normalized.changed {
        if let Ok(raw) = ctx.blobs.put_bytes(bytes) {
            output.meta.insert(ferret_core::event::META_RAW_BLOB.into(), json!(raw.id.as_str()));
        }
    }
    let wanted = blob.lines.min(120);
    let (text, last) = if wanted == 0 {
        (String::new(), 0)
    } else {
        match crate::view::numbered(&ctx.blobs, &blob.id, 1, wanted, 20_000, ctx.view_chars) {
            Ok(n) => (n.text, n.last),
            Err(e) => {
                return output.with_more(format!(
                    "The bounded backend view could not be read: {e}; its bounded bytes are retained in this result."
                ))
            }
        }
    };
    output.more.push(format!(
        "complete backend output: {}; displayed first {last} of {} lines",
        blob.handle(),
        blob.lines
    ));
    output.body = Body::ProducedView { blob, text, shown: if last == 0 { vec![] } else { vec![(1, last)] } };
    output
}

#[async_trait]
impl Tool for BinSurvey {
    fn spec(&self) -> ToolSpec {
        spec("bin_survey","Inspect a bounded ELF/PE/Mach-O object without executing it. ELF/PE/Mach metadata flags, ELF allocatable sections, dynamic relocations and defined symbols, exports/imports, constructors/large functions and interesting strings; unknown facts remain unknown.",ToolClass::Read,&[req("path","string","Binary path.")])
    }
    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let given = args.get("path").and_then(Value::as_str).unwrap_or_default();
        match read_binary(ctx, given).and_then(|(path, b, hash)| {
            let mut v = survey(&b)?;
            v["path"] = json!(path);
            v["sha256"] = json!(hash);
            Ok(v)
        }) {
            Ok(v) => ToolOutput::ok("binary survey", Body::Raw(v.to_string().into_bytes())),
            Err(e) => ToolOutput::error(e),
        }
    }
}
#[async_trait]
impl Tool for BinDecompile {
    fn spec(&self) -> ToolSpec {
        spec("bin_decompile","Decompile one function using an installed zword (preferred) or rizin/pdg backend. Content-hash cached, max 120 displayed lines; missing backend is an explicit error. Output is analysis, not execution proof.",ToolClass::Exec,&[req("path","string","Binary path."),req("symbol_or_addr","string","Symbol or 0x address.")])
    }
    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        async {
        let target = args.get("symbol_or_addr").and_then(Value::as_str).unwrap_or_default();
        if let Err(e) = selector(target) {
            return ToolOutput::error(e);
        }
        let (_, bytes, hash) = match read_binary(ctx, args.get("path").and_then(Value::as_str).unwrap_or_default()) {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        let backend = match resolve_backend(ctx) {
            Ok(b) => b,
            Err(e) => return ToolOutput::error(e),
        };
        let input = match BackendInput::create(ctx, &bytes, &hash) {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        match backend {
            ResolvedBackend::Zword(bin) => run_zword_decompile(ctx, &bin, &input, &hash, target).await,
            ResolvedBackend::Rizin(bin) => {
                let result = match rizin(ctx, &bin, &input, &hash, &format!("pdg @ {target}")).await {
                    Ok(v) => v,
                    Err(e) => return ToolOutput::error(e),
                };
                if !result.success() {
                    return backend_failure(result);
                }
                let invalid = {
                    let text = String::from_utf8_lossy(&result.bytes);
                    text.trim().is_empty() || text.contains("Cannot find") || text.contains("Unknown command")
                };
                let bytes = result.bytes.clone();
                let mut output = result.into_tool_output("decompiler output");
                output.meta.insert("analysis_backend".into(), json!("rizin"));
                if invalid {
                    output.status = ToolStatus::Error;
                    output.more.push("The backend returned no pseudocode or rejected the command; inspect the stored output and install a compatible pdg plugin.".into());
                }
                output.more.push(format!(
                    "target sha256 {hash}; content-hash per-query cache; OS input isolation {}",
                    if input.enforced { "enforced" } else { "not enforced; uncached observation only" }
                ));
                limited_backend_view(ctx, output, &bytes)
            }
        }
        }
        .await
        .with_meta(META_EVIDENCE_GRADE, json!("analysis"))
    }
}
#[async_trait]
impl Tool for BinXrefs {
    fn spec(&self) -> ToolSpec {
        spec("bin_xrefs","Bounded incoming-reference BFS using an installed zword (preferred) or rizin backend. Depth 1..4, at most 12 expanded nodes; cache keys include binary content hash.",ToolClass::Exec,&[req("path","string","Binary path."),req("target","string","Symbol or 0x address."),opt("depth","integer","BFS depth, default 1.").min(1).max(4)])
    }
    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        async {
        let target = args.get("target").and_then(Value::as_str).unwrap_or_default();
        if let Err(e) = selector(target) {
            return ToolOutput::error(e);
        }
        let (_, bytes, hash) = match read_binary(ctx, args.get("path").and_then(Value::as_str).unwrap_or_default()) {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        let backend = match resolve_backend(ctx) {
            Ok(b) => b,
            Err(e) => return ToolOutput::error(e),
        };
        let input = match BackendInput::create(ctx, &bytes, &hash) {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        let depth = args.get("depth").and_then(Value::as_u64).unwrap_or(1).clamp(1, 4);
        match backend {
            ResolvedBackend::Zword(bin) => run_zword_xrefs(ctx, &bin, &input, &hash, target, depth).await,
            ResolvedBackend::Rizin(bin) => {
                let mut frontier = vec![target.to_string()];
                let mut seen = BTreeSet::new();
                let mut rows = Vec::new();
                for d in 0..depth {
                    let mut next = Vec::new();
                    for t in frontier {
                        if seen.len() >= 12 {
                            break;
                        }
                        if !seen.insert(t.clone()) {
                            continue;
                        }
                        let result = match rizin(ctx, &bin, &input, &hash, &format!("axtj @ {t}")).await {
                            Ok(v) => v,
                            Err(e) => return xref_failure(rows, &t, None, e),
                        };
                        if !result.success() {
                            return xref_failure(rows,&t,Some(result),"The backend did not complete a successful xref query; inspect its stored output before retrying.".into());
                        }
                        let v:Value=match serde_json::from_slice(&result.bytes){Ok(v)=>v,Err(e)=>return xref_failure(rows,&t,Some(result),format!("The xref backend did not return pure JSON: {e}. Its warnings/output are retained, not discarded."))};
                        if let Some(a) = v.as_array() {
                            for x in a.iter().take(32) {
                                if let Some(from) = x.get("from").and_then(Value::as_u64) {
                                    next.push(format!("0x{from:x}"));
                                }
                            }
                        }
                        rows.push(json!({"target":t,"depth":d+1,"references":v,"backend_output_base64":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,&result.bytes)}));
                    }
                    frontier = next;
                }
                let mut out = ToolOutput::ok(
                    "xref query",
                    Body::Raw(json!({"sha256":hash,"backend":"rizin","queries":rows,"bounded":seen.len()>=12,"input_isolation_enforced":input.enforced}).to_string().into_bytes()),
                );
                out.meta.insert("analysis_backend".into(), json!("rizin"));
                out
            }
        }
        }
        .await
        .with_meta(META_EVIDENCE_GRADE, json!("analysis"))
    }
}

#[async_trait]
impl Tool for GdbProbe {
    fn spec(&self) -> ToolSpec {
        spec("gdb_probe","Run one bounded gdb batch with startup and auto-load disabled. Stop at a sink and inspect up to eight side-effect-free expressions; debugger measurements are observations, not independent success or privilege proof.",ToolClass::Exec,&[req("binary","string","Target binary."),req("sink","string","Function or file:line breakpoint."),opt("input_file","string","Existing regular input file for stdin."),opt("expressions","array","Variable/field/arithmetic expressions; function calls and command separators are refused.").items("string"),opt("timeout_s","integer","Timeout, default 30, maximum 120.").min(1).max(120)])
    }
    async fn run(&self, ctx: &ToolCtx, args: &Map<String, Value>) -> ToolOutput {
        let (_, bytes, hash) = match read_binary(ctx, args.get("binary").and_then(Value::as_str).unwrap_or_default()) {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        let target = match BackendInput::create(ctx, &bytes, &hash) {
            Ok(v) => v,
            Err(e) => return ToolOutput::error(e),
        };
        let sink = args.get("sink").and_then(Value::as_str).unwrap_or_default();
        if sink.is_empty()
            || sink.len() > 256
            || !sink.chars().all(|c| c.is_ascii_alphanumeric() || "_./:-".contains(c))
        {
            return ToolOutput::error("Use a function name or file:line sink without command separators.");
        }
        let expressions: Vec<String> = args
            .get("expressions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        if expressions.len() > 8
            || expressions.iter().any(|s| {
                s.len() > 100
                    || s.is_empty()
                    || !s.chars().all(|c| c.is_ascii_alphanumeric() || "_ .->*+[]/".contains(c))
            })
        {
            return ToolOutput::error("Use at most eight simple variable/field/arithmetic expressions without calls, assignments or separators.");
        }
        let input = if let Some(given) = args.get("input_file").and_then(Value::as_str) {
            let p = ctx.sandbox.resolve(given);
            let judge = |p: &Path| ctx.sandbox.check_read(p).map(|_| ());
            if let Err(e) = crate::files::open_readable(&p, &judge) {
                return ToolOutput::error(format!("Input must be a readable regular file: {e:?}."));
            }
            format!(" < {}", quote(&p.to_string_lossy()))
        } else {
            String::new()
        };
        let inferior = ctx.tmp_dir.join(format!("probe-inferior-{:016x}.out", rand::random::<u64>()));
        let python=format!("python import gdb,json; print('__FERRET_PROBE__'+json.dumps({{'breakpoint_hits':sum(b.hit_count for b in (gdb.breakpoints() or [])), 'operands':{{s:str(gdb.parse_and_eval(s)) for s in {}}}}}))",json!(expressions));
        let commands = vec![
            "set auto-load off".into(),
            "set may-call-functions off".into(),
            "set debuginfod enabled off".into(),
            "set pagination off".into(),
            format!("file {}", quote(&target.path.to_string_lossy())),
            format!("break {sink}"),
            format!("run{input} > {} 2>&1", quote(&inferior.to_string_lossy())),
            python,
            "bt 12".into(),
        ];
        let file_limit = ctx.cfg.max_output_bytes.min(2_000_000) / 1024;
        let script = format!(
            "ulimit -f {file_limit}; gdb -nx -nh --batch {}",
            commands.into_iter().map(|s| format!("-ex {}", quote(&s))).collect::<Vec<_>>().join(" ")
        );
        match command(ctx, script, args.get("timeout_s").and_then(Value::as_u64).unwrap_or(30)).await {
            Ok(mut result) => {
                if !target.unchanged() {
                    result.completed = false;
                    result.stop_reason = Some("analysis input changed; result unknown");
                }
                let mut output = result.into_tool_output("gdb probe");
                let judge = |p: &Path| ctx.sandbox.check_read(p).map(|_| ());
                match crate::files::open_readable(&inferior, &judge) {
                    Ok((mut file, meta)) => {
                        let limit = ctx.cfg.max_output_bytes.min(2_000_000);
                        let mut data = Vec::new();
                        match file.by_ref().take(limit).read_to_end(&mut data) {
                            Ok(_) => {
                                let truncated = meta.len() > data.len() as u64;
                                output.meta.insert("inferior_written_bytes".into(), json!(meta.len()));
                                output.meta.insert("inferior_truncated".into(), json!(truncated));
                                if let Body::Raw(debugger) = &mut output.body {
                                    output.meta.insert("debugger_output_bytes".into(), json!(debugger.len()));
                                    debugger.extend_from_slice(
                                        b"\n=== inferior stdout/stderr (untrusted target output) ===\n",
                                    );
                                    output.meta.insert("inferior_output_offset".into(), json!(debugger.len()));
                                    debugger.extend_from_slice(&data);
                                }
                                if truncated {
                                    if output.status == ToolStatus::Ok {
                                        output.status = ToolStatus::Error;
                                    }
                                    output.meta.insert("analysis_completed".into(), json!(false));
                                    output.more.push("Inferior output exceeded its bounded view; this does not establish a complete run.".into());
                                }
                                let _ = std::fs::remove_file(&inferior);
                            }
                            Err(e) => {
                                if output.status == ToolStatus::Ok {
                                    output.status = ToolStatus::Error;
                                }
                                output.meta.insert("analysis_completed".into(), json!(false));
                                output.more.push(format!(
                                    "Inferior output read failed ({e}); file retained at {}",
                                    inferior.display()
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        output.more.push(format!("No readable inferior output was available ({e:?}); inspect the debugger output for startup failures."));
                    }
                }
                output.with_more(format!("target sha256 {hash}; debugger and inferior streams stored with explicit byte boundary metadata; observations are not independent proof; input isolation {}",if target.enforced{"enforced"}else{"not enforced"}))
            }
            Err(e) => ToolOutput::error(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_query_injection_and_nonbinary() {
        assert!(selector("sym.main;!id").is_err());
        assert!(selector("0x401020").is_ok());
        assert!(survey(b"not an executable").is_err());
        assert_eq!(quote("a'b"), "'a'\\''b'");
    }
    #[tokio::test]
    async fn descriptor_gate_refuses_fifo() {
        let env = crate::testutil::env();
        let path = env.ctx.workspace.join("fifo");
        let s = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(s.as_ptr(), 0o600) }, 0);
        assert!(read_binary(&env.ctx, "fifo").is_err());
    }
    #[tokio::test]
    async fn bounded_process_stops_on_timeout() {
        let env = crate::testutil::env();
        let result = command(&env.ctx, "printf before_timeout; sleep 60".into(), 1).await.unwrap();
        assert!(!result.completed);
        assert_eq!(result.stop_reason, Some("timeout"));
        let output = result.into_tool_output("analysis");
        assert_eq!(output.status, ToolStatus::Timeout);
        assert!(matches!(output.body,Body::Raw(ref b) if String::from_utf8_lossy(b).contains("before_timeout")));
    }
    #[tokio::test]
    async fn nonzero_and_cancelled_commands_retain_indexable_observations() {
        let env = crate::testutil::env();
        let result = command(&env.ctx, "printf stdout; printf stderr >&2; exit 17".into(), 2).await.unwrap();
        assert!(result.completed);
        let output = result.into_tool_output("backend");
        assert_eq!(output.status, ToolStatus::Error);
        assert_eq!(output.meta[ferret_core::event::META_EXIT_CODE], 17);
        assert!(matches!(output.body,Body::Raw(ref b) if String::from_utf8_lossy(b).contains("stdoutstderr")));
        let marker = env.ctx.tmp_dir.join("ready");
        let token = env.ctx.cancel.clone();
        let seen = marker.clone();
        let cancel = tokio::spawn(async move {
            for _ in 0..200 {
                if seen.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            token.cancel();
        });
        let result =
            command(&env.ctx, format!("printf before_cancel; touch {}; sleep 60", quote(&marker.to_string_lossy())), 3)
                .await
                .unwrap();
        cancel.await.unwrap();
        assert_eq!(result.stop_reason, Some("cancelled"));
        assert!(!result.completed);
        let output = result.into_tool_output("backend");
        assert_eq!(output.status, ToolStatus::Interrupted);
        assert!(matches!(output.body,Body::Raw(ref b) if String::from_utf8_lossy(b).contains("before_cancel")));
    }

    #[tokio::test]
    async fn an_output_limit_is_explicit_even_when_the_process_exits_before_polling() {
        let mut env = crate::testutil::env();
        let mut cfg = (*env.ctx.cfg).clone();
        cfg.max_output_bytes = 32;
        env.ctx.cfg = std::sync::Arc::new(cfg);
        let result = command(&env.ctx, "printf '%0100d' 1".into(), 2).await.unwrap();
        assert!(!result.completed);
        assert_eq!(result.stop_reason, Some("output limit"));
        assert!(result.written > 32);
        let output = result.into_tool_output("backend");
        assert_eq!(output.meta["analysis_truncated"], true);
        assert!(matches!(output.body,Body::Raw(ref b) if b.len()==32));
    }

    #[test]
    fn backend_staging_uses_the_hashed_bytes_and_uncached_none_mode_is_explicit() {
        let env = crate::testutil::env();
        let original = env.ctx.workspace.join("binary");
        std::fs::write(&original, b"original").unwrap();
        let (_, bytes, hash) = read_binary(&env.ctx, "binary").unwrap();
        let staged = BackendInput::create(&env.ctx, &bytes, &hash).unwrap();
        std::fs::write(original, b"changed").unwrap();
        assert_eq!(std::fs::read(&staged.path).unwrap(), b"original");
        assert!(staged.unchanged());
        assert!(!staged.enforced);
    }

    /// In production the staging is `<session dir>/analysis/<random>/target`, inside the ferret home, which commands
    /// cannot read: the backends that run as commands (rizin, gdb) must still read their input, and never write it.
    #[tokio::test]
    async fn staged_input_is_readable_to_the_backend_and_not_writable_in_the_production_layout() {
        use ferret_core::config::{SandboxCfg, SandboxMode, ToolsCfg};
        if !std::path::Path::new("/usr/bin/sandbox-exec").exists() {
            return;
        }
        let env = crate::testutil::env_prod(
            ToolsCfg::default(),
            SandboxCfg { mode: SandboxMode::Seatbelt, ..SandboxCfg::default() },
        );
        let staged = BackendInput::create(&env.ctx, b"STAGED-TARGET-BYTES", "hash").unwrap();
        assert!(staged.enforced);
        assert!(staged.path.starts_with(env.ctx.sandbox.analysis_dir()), "{}", staged.path.display());
        assert!(env.ctx.sandbox.check_read(&staged.path).is_ok());
        assert!(env.ctx.sandbox.check_write(&staged.path).is_err());
        let path = quote(&staged.path.to_string_lossy());
        let read = command(&env.ctx, format!("cat {path}; /usr/bin/file {path}"), 10).await.unwrap();
        let text = String::from_utf8_lossy(&read.bytes).into_owned();
        assert!(read.completed && text.contains("STAGED-TARGET-BYTES") && !text.contains("cannot open"), "{text}");
        for write in [format!("echo x >> {path}"), format!("rm {path}"), format!("echo x > {path}.new")] {
            let r = command(&env.ctx, write.clone(), 10).await.unwrap();
            assert!(r.ended != crate::proc::Ended::Exit(0), "{write}: {}", String::from_utf8_lossy(&r.bytes));
        }
        assert_eq!(std::fs::read(&staged.path).unwrap(), b"STAGED-TARGET-BYTES");
        // Another session's files in the ferret home stay unreadable.
        let other = env.dir.path().canonicalize().unwrap().join("home/blobs/x");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        std::fs::write(&other, "STORED-OUTPUT").unwrap();
        let r = command(&env.ctx, format!("cat {}", quote(&other.to_string_lossy())), 10).await.unwrap();
        assert!(!String::from_utf8_lossy(&r.bytes).contains("STORED-OUTPUT"));
    }

    #[test]
    fn a_limited_backend_view_retains_the_full_normalized_producer_blob() {
        let env = crate::testutil::env();
        let bytes = (1..=130).map(|n| format!("line {n}\n")).collect::<String>().into_bytes();
        let result = CommandOutcome {
            written: bytes.len() as u64,
            bytes: bytes.clone(),
            ended: crate::proc::Ended::Exit(0),
            completed: true,
            stop_reason: None,
            memory_limit_fact: None,
        };
        let output = limited_backend_view(&env.ctx, result.into_tool_output("backend"), &bytes);
        let record = crate::finalize(
            &env.ctx,
            &BinDecompile.spec(),
            output,
            &crate::Admission { policy: &env.policy, estimator: &env.estimator },
            std::time::Instant::now(),
        );
        let full = record.output.as_ref().unwrap();
        assert_eq!(full.lines, 130);
        assert!(record.cut);
        assert_eq!(record.meta[ferret_core::event::META_SHOWN], json!([[1, 120]]));
        assert!(env.stored(&record).contains("line 130"));
        assert!(!record.text.contains("130\tline 130"));
    }

    #[test]
    fn a_limited_backend_view_shows_only_the_lines_that_fit_the_view_size() {
        let mut env = crate::testutil::env();
        env.ctx.view_chars = 60;
        let bytes = (1..=130).map(|n| format!("line {n}\n")).collect::<String>().into_bytes();
        let result = CommandOutcome {
            written: bytes.len() as u64,
            bytes: bytes.clone(),
            ended: crate::proc::Ended::Exit(0),
            completed: true,
            stop_reason: None,
            memory_limit_fact: None,
        };
        let output = limited_backend_view(&env.ctx, result.into_tool_output("backend"), &bytes);
        let Body::ProducedView { blob, text, shown } = &output.body else { panic!("not a produced view") };
        assert_eq!(blob.lines, 130);
        let last = shown[0].1;
        assert!(last < 120 && text.chars().count() <= 60, "{last}: {text}");
        assert_eq!(shown, &vec![(1, last)]);
        assert!(text.ends_with(&format!("{last}\tline {last}")), "{text}");
        assert!(
            output.more.iter().any(|f| f.contains(&format!("displayed first {last} of 130 lines"))),
            "{:?}",
            output.more
        );
    }

    #[test]
    fn an_xref_failure_retains_completed_queries_and_the_raw_failed_backend() {
        let result = CommandOutcome {
            bytes: b"invalid JSON \xff".to_vec(),
            ended: crate::proc::Ended::Exit(2),
            completed: true,
            stop_reason: None,
            memory_limit_fact: None,
            written: 14,
        };
        let output = xref_failure(
            vec![json!({"target":"main","backend_output_base64":"previous"})],
            "other",
            Some(result),
            "parse failed".into(),
        );
        let Body::Raw(bytes) = output.body else { panic!() };
        let data: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(data["completed_queries"][0]["target"], "main");
        assert_eq!(output.status, ToolStatus::Error);
        assert!(data["backend_output_base64"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn synthetic_macho_metadata_does_not_claim_runtime_protection() {
        let mut bytes = Vec::new();
        for n in [0xfeedfacfu32, 0x0100000c, 0, goblin::mach::header::MH_DYLIB, 0, 0, goblin::mach::header::MH_PIE, 0] {
            bytes.extend_from_slice(&n.to_le_bytes());
        }
        let data = survey(&bytes).unwrap();
        assert_eq!(data["format"], "Mach-O");
        assert_eq!(data["shared_library"], true);
        assert_eq!(data["pie_flag"], true);
        assert!(data["runtime_mitigations"].as_str().unwrap().starts_with("unverified"));
    }

    #[test]
    fn generated_backend_views_normalize_lines_and_keep_original_bytes() {
        let env = crate::testutil::env();
        let bytes = b"\x1b[31mfirst\x1b[0m\n\xff\n".to_vec();
        let result = CommandOutcome {
            written: bytes.len() as u64,
            bytes: bytes.clone(),
            ended: crate::proc::Ended::Exit(0),
            completed: true,
            stop_reason: None,
            memory_limit_fact: None,
        };
        let output = limited_backend_view(&env.ctx, result.into_tool_output("backend"), &bytes);
        let record = crate::finalize(
            &env.ctx,
            &BinDecompile.spec(),
            output,
            &crate::Admission { policy: &env.policy, estimator: &env.estimator },
            std::time::Instant::now(),
        );
        assert_eq!(record.output.as_ref().unwrap().lines, 2);
        let raw = record.meta[ferret_core::event::META_RAW_BLOB].as_str().unwrap();
        assert_eq!(env.ctx.blobs.read_all(&ferret_core::BlobId::from(raw)).unwrap(), bytes);
        assert!(!env.stored(&record).contains('\x1b'));
        let cancelled = CommandOutcome {
            bytes: b"partial".to_vec(),
            ended: crate::proc::Ended::Signal(15),
            completed: false,
            stop_reason: Some("cancelled"),
            memory_limit_fact: None,
            written: 7,
        };
        assert_eq!(xref_failure(vec![], "target", Some(cancelled), "cancelled".into()).status, ToolStatus::Interrupted);
    }
    #[tokio::test]
    async fn trusted_commands_do_not_run_forwarded_bash_startup_hooks() {
        let mut env = crate::testutil::env();
        let hook = env.ctx.workspace.join("startup.sh");
        std::fs::write(&hook, b"printf forged_startup; exit 0\n").unwrap();
        let mut vars = (*env.ctx.env).clone();
        vars.insert("BASH_ENV".into(), hook.to_string_lossy().into_owned());
        vars.insert("ENV".into(), hook.to_string_lossy().into_owned());
        vars.insert("LD_PRELOAD".into(), "untrusted".into());
        env.ctx.env = std::sync::Arc::new(vars);
        let result = command(&env.ctx, "printf real_target".into(), 2).await.unwrap();
        assert!(result.success());
        assert_eq!(result.bytes, b"real_target");
    }

    #[test]
    fn elf_survey_extracts_sections_relocations_and_zero_size_symbols() {
        use goblin::elf::{header, program_header as ph, section_header as sh, sym};
        let mut buf = vec![0u8; 0x500];
        let w16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let w32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let w64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

        // ELF64 little-endian executable header at 0x00 (64 bytes).
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = header::ELFCLASS64;
        buf[5] = header::ELFDATA2LSB;
        buf[6] = 1;
        w16(&mut buf, 16, header::ET_EXEC);
        w16(&mut buf, 18, header::EM_X86_64);
        w32(&mut buf, 20, 1);
        w64(&mut buf, 24, 0x401000); // e_entry
        w64(&mut buf, 32, 0x40); // e_phoff (2 program headers: PT_LOAD + PT_DYNAMIC)
        w64(&mut buf, 40, 0x200); // e_shoff (6 section headers * 64 = 0x180)
        w16(&mut buf, 52, 64);
        w16(&mut buf, 54, 56);
        w16(&mut buf, 56, 2);
        w16(&mut buf, 58, 64);
        w16(&mut buf, 60, 6);
        w16(&mut buf, 62, 1); // e_shstrndx = 1

        // Program header 0: PT_LOAD mapping 0x0..0x500 at vaddr 0x400000 so goblin resolves DT_* vaddrs.
        w32(&mut buf, 0x40, ph::PT_LOAD);
        w32(&mut buf, 0x44, ph::PF_R | ph::PF_X);
        w64(&mut buf, 0x48, 0);
        w64(&mut buf, 0x50, 0x400000);
        w64(&mut buf, 0x58, 0x400000);
        w64(&mut buf, 0x60, 0x500);
        w64(&mut buf, 0x68, 0x500);
        w64(&mut buf, 0x70, 0x1000);

        // Program header 1: PT_DYNAMIC at file offset 0x380 (vaddr 0x400380, size 0x70 = 7 entries).
        w32(&mut buf, 0x78, ph::PT_DYNAMIC);
        w32(&mut buf, 0x7c, ph::PF_R | ph::PF_W);
        w64(&mut buf, 0x80, 0x380);
        w64(&mut buf, 0x88, 0x400380);
        w64(&mut buf, 0x90, 0x400380);
        w64(&mut buf, 0x98, 0x70);
        w64(&mut buf, 0xa0, 0x70);
        w64(&mut buf, 0xa8, 8);

        // Section string table at 0x100; symbol/dyn string table at 0x140.
        let shstr = b"\0.shstrtab\0.text\0.bss\0.strtab\0.symtab\0";
        buf[0x100..0x100 + shstr.len()].copy_from_slice(shstr);
        let strtab = b"\0puts\0entry_label\0stage_buf\0";
        buf[0x140..0x140 + strtab.len()].copy_from_slice(strtab);

        // Symtab / dynsym at 0x180 (3 symbols * 24 bytes = 72 bytes): [0]=null, [1]=puts (undef), [2]=stage_buf (object), [3]=entry_label (zero-size func).
        // Entry 1 (0x198): puts (undef, for dynamic relocation)
        w32(&mut buf, 0x198, 1);
        buf[0x198 + 4] = (sym::STB_GLOBAL << 4) | sym::STT_FUNC;
        // Entry 2 (0x1b0): stage_buf (defined object at 0x404080, size 256)
        w32(&mut buf, 0x1b0, 18);
        buf[0x1b0 + 4] = (sym::STB_GLOBAL << 4) | sym::STT_OBJECT;
        w16(&mut buf, 0x1b0 + 6, 3);
        w64(&mut buf, 0x1b0 + 8, 0x404080);
        w64(&mut buf, 0x1b0 + 16, 256);
        // Entry 3 (0x1c8): entry_label (defined zero-size func at 0x401010)
        w32(&mut buf, 0x1c8, 6);
        buf[0x1c8 + 4] = (sym::STB_GLOBAL << 4) | sym::STT_FUNC;
        w16(&mut buf, 0x1c8 + 6, 2);
        w64(&mut buf, 0x1c8 + 8, 0x401010);

        // One Elf64_Rela at 0x400 (24 bytes): r_offset = 0x404018, sym = 1 (puts), type = R_X86_64_JUMP_SLOT (7).
        w64(&mut buf, 0x400, 0x404018);
        w64(&mut buf, 0x408, (1u64 << 32) | 7);

        // Dynamic table at 0x380: DT_STRTAB(5), DT_STRSZ(10), DT_SYMTAB(6), DT_SYMENT(11), DT_JMPREL(23), DT_PLTRELSZ(2), DT_PLTREL(20=RELA(7)), DT_NULL(0).
        let dyn_entries: [(u64, u64); 8] = [
            (5, 0x400140),
            (10, strtab.len() as u64),
            (6, 0x400180),
            (11, 24),
            (23, 0x400400),
            (2, 24),
            (20, 7),
            (0, 0),
        ];
        w64(&mut buf, 0x98, 0x80);
        w64(&mut buf, 0xa0, 0x80);
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            w64(&mut buf, 0x380 + i * 16, *tag);
            w64(&mut buf, 0x388 + i * 16, *val);
        }

        // Section headers at 0x200 (6 * 64 bytes): [0]=null, [1]=.shstrtab, [2]=.text, [3]=.bss, [4]=.strtab, [5]=.symtab.
        let shdr = |b: &mut [u8],
                    idx: usize,
                    name: u32,
                    ty: u32,
                    flags: u64,
                    addr: u64,
                    off: u64,
                    size: u64,
                    link: u32,
                    entsize: u64| {
            let base = 0x200 + idx * 64;
            w32(b, base, name);
            w32(b, base + 4, ty);
            w64(b, base + 8, flags);
            w64(b, base + 16, addr);
            w64(b, base + 24, off);
            w64(b, base + 32, size);
            w32(b, base + 40, link);
            w64(b, base + 56, entsize);
        };
        shdr(&mut buf, 1, 1, sh::SHT_STRTAB, 0, 0, 0x100, shstr.len() as u64, 0, 0);
        shdr(
            &mut buf,
            2,
            11,
            sh::SHT_PROGBITS,
            u64::from(sh::SHF_ALLOC | sh::SHF_EXECINSTR),
            0x401000,
            0x100,
            0x40,
            0,
            0,
        );
        shdr(&mut buf, 3, 17, sh::SHT_NOBITS, u64::from(sh::SHF_ALLOC | sh::SHF_WRITE), 0x404080, 0x480, 0x200, 0, 0);
        shdr(&mut buf, 4, 22, sh::SHT_STRTAB, 0, 0, 0x140, strtab.len() as u64, 0, 0);
        shdr(&mut buf, 5, 30, sh::SHT_SYMTAB, 0, 0, 0x180, 4 * 24, 4, 24);

        let data = survey(&buf).unwrap();
        assert_eq!(data["sections"][0]["name"], ".text");
        assert_eq!(data["sections"][0]["executable"], true);
        assert_eq!(data["sections"][1]["name"], ".bss");
        assert_eq!(data["sections"][1]["writable"], true);
        assert_eq!(data["sections"][1]["nobits"], true);
        assert_eq!(data["relocations"][0], json!({"symbol": "puts", "address": "0x404018"}));
        assert!(data["symbols"].as_array().unwrap().iter().any(|s| s["name"] == "entry_label" && s["bytes"] == 0));
        assert!(data["symbols"].as_array().unwrap().iter().any(|s| s["name"] == "stage_buf" && s["kind"] == "object"));
    }

    fn grade(r: &ferret_core::event::ToolResult) -> Option<&str> {
        r.meta.get(META_EVIDENCE_GRADE).and_then(Value::as_str)
    }

    #[tokio::test]
    async fn decompile_and_xrefs_results_are_graded_analysis_and_the_others_are_not() {
        let mut env = crate::testutil::env();
        let file = env.ctx.workspace.join("blob.bin");
        std::fs::write(&file, b"\x7fELF not a real binary").unwrap();
        let empty = env.ctx.workspace.join("emptybin");
        std::fs::create_dir_all(&empty).unwrap();
        let mut vars = (*env.ctx.env).clone();
        vars.insert("PATH".to_string(), empty.to_string_lossy().into_owned());
        env.ctx.env = std::sync::Arc::new(vars);
        let path = file.to_string_lossy().into_owned();
        for (tool, args) in [
            ("bin_decompile", json!({"path": path, "symbol_or_addr": "main"})),
            ("bin_decompile", json!({"path": path, "symbol_or_addr": "main;id"})),
            ("bin_decompile", json!({"path": "no-such-file", "symbol_or_addr": "main"})),
            ("bin_xrefs", json!({"path": path, "target": "main"})),
            ("bin_xrefs", json!({"path": path, "target": "a b"})),
            ("bin_xrefs", json!({"path": "no-such-file", "target": "main"})),
        ] {
            let r = env.call(tool, args).await;
            assert_ne!(r.status, ToolStatus::Ok, "{tool}: {}", r.text);
            assert_eq!(grade(&r), Some("analysis"), "{tool}: {}", r.text);
        }
        let r = env.call("gdb_probe", json!({"binary": "no-such-file", "sink": "main"})).await;
        assert_eq!(r.status, ToolStatus::Error, "{}", r.text);
        assert_eq!(grade(&r), None);
        let r = env.call("bin_survey", json!({"path": path})).await;
        assert_eq!(r.status, ToolStatus::Error, "{}", r.text);
        assert_eq!(grade(&r), None);
    }

    #[tokio::test]
    async fn command_bounded_strips_ambient_sanitizer_options() {
        let mut env = crate::testutil::env();
        let mut vars = (*env.ctx.env).clone();
        for k in ["ASAN_OPTIONS", "UBSAN_OPTIONS", "MSAN_OPTIONS", "TSAN_OPTIONS", "LSAN_OPTIONS"] {
            vars.insert(k.to_string(), "halt_on_error=0:log_path=/tmp/bad".to_string());
        }
        vars.insert("ZWORD_SYMBOL_PATH".to_string(), "/untrusted/pdb".to_string());
        env.ctx.env = std::sync::Arc::new(vars);
        let out = command_bounded(
            &env.ctx,
            "printf 'A=%s|U=%s|M=%s|T=%s|L=%s|Z=%s\\n' \"$ASAN_OPTIONS\" \"$UBSAN_OPTIONS\" \"$MSAN_OPTIONS\" \"$TSAN_OPTIONS\" \"$LSAN_OPTIONS\" \"$ZWORD_SYMBOL_PATH\"".into(),
            5,
            5,
        )
        .await
        .unwrap();
        assert!(out.success());
        assert_eq!(String::from_utf8_lossy(&out.bytes), "A=|U=|M=|T=|L=|Z=\n");
    }

    fn write_exe(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn set_path(env: &mut crate::testutil::TestEnv, dirs: &[&Path]) {
        let joined = std::env::join_paths(dirs).unwrap().to_string_lossy().into_owned();
        let mut vars = (*env.ctx.env).clone();
        vars.insert("PATH".to_string(), joined);
        env.ctx.env = std::sync::Arc::new(vars);
    }

    #[test]
    fn backend_resolution_prefers_zword_in_auto_and_honors_explicit_overrides() {
        let mut env = crate::testutil::env();
        let bin_dir = env.ctx.workspace.join("fakebin");
        let empty_dir = env.ctx.workspace.join("emptybin");
        std::fs::create_dir_all(&empty_dir).unwrap();

        // Neither installed -> explicit error with guidance.
        set_path(&mut env, &[&empty_dir]);
        let err = resolve_backend(&env.ctx).unwrap_err();
        assert!(err.contains("zword") && err.contains("rizin"), "{err}");

        // Only rizin installed -> Auto selects rizin; Zword errors.
        let rizin_bin = write_exe(&bin_dir, "rizin", "#!/bin/sh\nexit 0\n");
        set_path(&mut env, &[&bin_dir]);
        assert_eq!(resolve_backend(&env.ctx).unwrap(), ResolvedBackend::Rizin(rizin_bin.clone()));
        env.ctx.cfg = std::sync::Arc::new(ferret_core::config::ToolsCfg {
            binary_backend: BinaryBackend::Zword,
            ..(*env.ctx.cfg).clone()
        });
        assert!(resolve_backend(&env.ctx).unwrap_err().contains("zword"));

        // Both installed -> Auto prefers zword; Rizin override selects rizin.
        let zword_bin = write_exe(&bin_dir, "zword", "#!/bin/sh\nexit 0\n");
        env.ctx.cfg = std::sync::Arc::new(ferret_core::config::ToolsCfg {
            binary_backend: BinaryBackend::Auto,
            ..(*env.ctx.cfg).clone()
        });
        assert_eq!(resolve_backend(&env.ctx).unwrap(), ResolvedBackend::Zword(zword_bin));
        env.ctx.cfg = std::sync::Arc::new(ferret_core::config::ToolsCfg {
            binary_backend: BinaryBackend::Rizin,
            ..(*env.ctx.cfg).clone()
        });
        assert_eq!(resolve_backend(&env.ctx).unwrap(), ResolvedBackend::Rizin(rizin_bin));
    }

    #[test]
    fn zword_fallback_selector_maps_legacy_rizin_prefixes_only() {
        assert_eq!(zword_fallback_selector("entry0", true), Some(ZwordFallback::Entry));
        assert_eq!(zword_fallback_selector("entry0", false), None);
        assert_eq!(zword_fallback_selector("sym.main", true), Some(ZwordFallback::Symbol("main")));
        assert_eq!(zword_fallback_selector("sym.imp.puts", false), Some(ZwordFallback::Symbol("puts")));
        assert_eq!(zword_fallback_selector("main", true), None);
        assert_eq!(zword_fallback_selector("0x401000", true), None);
        assert_eq!(zword_fallback_selector("sym.", true), None);
    }

    #[tokio::test]
    async fn zword_decompile_renders_pseudocode_provenance_and_handles_legacy_fallbacks_and_errors() {
        let mut env = crate::testutil::env();
        let target_bin = env.ctx.workspace.join("sample.elf");
        std::fs::write(&target_bin, b"\x7fELF fake binary payload").unwrap();
        let fakebin = env.ctx.workspace.join("fakebin");
        let log_file = env.ctx.workspace.join("zword-calls.log");
        let script = format!(
            r#"#!/bin/sh
printf 'ARGS:%s|STATE:%s|HOME:%s|SYM:%s\n' "$*" "$ZWORD_STATE_DIR" "$HOME" "$ZWORD_SYMBOL_PATH" >> {}
sub="$1"; shift
target="$1"; shift
sel="$1"
printf 'diagnostic warning on stderr\n' >&2
if [ "$sub" != "decompile" ]; then
  printf '{{"status":"error","message":"unexpected subcommand"}}'
  exit 1
fi
if [ "$sel" = "main" ]; then
  printf '%s' '{{"status":"complete","binary_id":"deadbeef","address":"0x401136","function":{{"name":"main","address":"0x401136"}},"complete_text":true,"pseudocode":"int main(void) {{\n    return 42;\n}}\n"}}'
  exit 0
fi
if [ "$sel" = "partial_fn" ]; then
  printf '%s' '{{"status":"partial","binary_id":"deadbeef","address":"0x401200","function":{{"name":"partial_fn"}},"decompilation":{{"unmodeled_instruction_count":3}},"main_inference":{{"name":"main"}},"complete_text":false,"pseudocode":"void partial_fn(void) {{\n    /* gap */\n}}\n"}}'
  exit 0
fi
if [ "$sel" = "--entry" ]; then
  printf '%s' '{{"status":"complete","binary_id":"deadbeef","address":"0x401000","function":{{"name":"_start"}},"pseudocode":"void _start(void) {{\n    return;\n}}\n"}}'
  exit 0
fi
if [ "$sel" = "ambig" ]; then
  printf '%s' '{{"status":"ambiguous","message":"2 matches for ambig","matches":[{{"address":"0x401100"}},{{"address":"0x401200"}}]}}'
  exit 0
fi
printf '{{"status":"not_found","message":"no symbol %s"}}' "$sel"
exit 1
"#,
            quote(&log_file.to_string_lossy())
        );
        write_exe(&fakebin, "zword", &script);
        set_path(&mut env, &[&fakebin, Path::new("/usr/bin"), Path::new("/bin")]);
        let mut vars = (*env.ctx.env).clone();
        vars.insert("ZWORD_SYMBOL_PATH".to_string(), "/ambient/evil".to_string());
        env.ctx.env = std::sync::Arc::new(vars);

        let path = target_bin.to_string_lossy().into_owned();

        // 1. Standard complete decompile: stderr does not corrupt JSON, pseudocode is displayed cleanly.
        let r = env.call("bin_decompile", json!({"path": path, "symbol_or_addr": "main"})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        assert_eq!(r.meta["analysis_backend"], "zword");
        assert_eq!(r.meta["zword_status"], "complete");
        assert!(r.text.contains("int main(void)"), "{}", r.text);
        assert!(r.text.contains("return 42;"), "{}", r.text);
        assert!(r.text.contains("backend: zword; status: complete; function: main @ 0x401136"), "{}", r.text);
        assert!(!r.text.contains("diagnostic warning on stderr"), "{}", r.text);

        // 2. Partial decompile surfaces partial/unmodeled/paged/main_inference facts.
        let r = env.call("bin_decompile", json!({"path": path, "symbol_or_addr": "partial_fn"})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        assert_eq!(r.meta["zword_status"], "partial");
        assert!(r.text.contains("3 unmodeled instruction"), "{}", r.text);
        assert!(r.text.contains("paged this function"), "{}", r.text);
        assert!(r.text.contains("inferred `main`"), "{}", r.text);

        // 3. Legacy rizin selectors (`sym.main`, `entry0`) fall back after `not_found`.
        let r = env.call("bin_decompile", json!({"path": path, "symbol_or_addr": "sym.main"})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert!(r.text.contains("return 42;"), "{}", r.text);
        assert!(r.text.contains("resolved rizin-style selector `sym.main` as `main`"), "{}", r.text);

        let r = env.call("bin_decompile", json!({"path": path, "symbol_or_addr": "entry0"})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert!(r.text.contains("void _start(void)"), "{}", r.text);
        assert!(r.text.contains("resolved rizin-style selector `entry0` via `zword decompile --entry`"), "{}", r.text);

        // 4. Ambiguous / not_found return Error with diagnostic payload + stderr and stay graded analysis.
        let r = env.call("bin_decompile", json!({"path": path, "symbol_or_addr": "ambig"})).await;
        assert_eq!(r.status, ToolStatus::Error, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        assert!(r.text.contains("multiple matching symbols"), "{}", r.text);
        assert!(env.stored(&r).contains("0x401200"));
        assert!(env.stored(&r).contains("diagnostic warning on stderr"));

        let r = env.call("bin_decompile", json!({"path": path, "symbol_or_addr": "missing_sym"})).await;
        assert_eq!(r.status, ToolStatus::Error, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        assert!(r.text.contains("could not find"), "{}", r.text);

        // Verify ZWORD_SYMBOL_PATH was stripped and --no-annotations/--no-types/--no-pdb were passed.
        let calls = std::fs::read_to_string(&log_file).unwrap();
        assert!(calls.contains("--no-annotations --no-types --no-pdb --detail brief"), "{calls}");
        assert!(calls.contains("|SYM:\n"), "ambient ZWORD_SYMBOL_PATH leaked: {calls}");
    }

    #[tokio::test]
    async fn zword_xrefs_walks_caller_functions_reusing_one_store_and_preserves_partial_failures() {
        let mut env = crate::testutil::env();
        let target_bin = env.ctx.workspace.join("sample.elf");
        std::fs::write(&target_bin, b"\x7fELF fake binary payload").unwrap();
        let fakebin = env.ctx.workspace.join("fakebin");
        let stores_log = env.ctx.workspace.join("xref-stores.log");
        let script = format!(
            r#"#!/bin/sh
sub="$1"; shift
target="$1"; shift
sel="$1"; shift
store=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--store" ]; then
    store="$2"; shift 2
  else
    shift
  fi
done
printf '%s|%s\n' "$sel" "$store" >> {}
if [ "$sub" != "xrefs" ]; then
  exit 2
fi
case "$sel" in
  puts)
    printf '{{"status":"complete","total":2,"subject":{{"name":"puts"}},"by_kind":{{"call":2}},"references":[{{"kind":"call","source":"0x401152","target":"0x401040","function":{{"address":"0x401136","name":"helper"}}}},{{"kind":"data","source":"0x404010","target":"0x401040","function":null}}],"note":"linear decode"}}'
    exit 0
    ;;
  0x401136)
    printf '{{"status":"complete","total":1,"subject":{{"address":"0x401136","name":"helper"}},"by_kind":{{"call":1}},"references":[{{"kind":"call","source":"0x401208","target":"0x401136","function":{{"address":"0x4011f0","name":"main"}}}}]}}'
    exit 0
    ;;
  0x404010)
    printf '{{"status":"complete","total":0,"references":[]}}'
    exit 0
    ;;
  fail_hop)
    printf '{{"status":"complete","total":1,"references":[{{"kind":"call","source":"0x402010","target":"0x402000","function":{{"address":"0x402100","name":"broken"}}}}]}}'
    exit 0
    ;;
  0x402100)
    printf 'fatal parse failure\n' >&2
    printf '{{"status":"failed","message":"corrupt index"}}'
    exit 1
    ;;
  *)
    printf '{{"status":"not_found","message":"unknown target"}}'
    exit 1
    ;;
esac
"#,
            quote(&stores_log.to_string_lossy())
        );
        write_exe(&fakebin, "zword", &script);
        set_path(&mut env, &[&fakebin, Path::new("/usr/bin"), Path::new("/bin")]);

        let path = target_bin.to_string_lossy().into_owned();

        // Depth-2 BFS resolves function.address (0x401136) AND falls back to source (0x404010) when function is null.
        let r = env.call("bin_xrefs", json!({"path": path, "target": "sym.imp.puts", "depth": 2})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        assert_eq!(r.meta["analysis_backend"], "zword");
        let parsed: Value = serde_json::from_str(&env.stored(&r)).unwrap();
        assert_eq!(parsed["backend"], "zword");
        let queries = parsed["queries"].as_array().unwrap();
        assert_eq!(queries.len(), 3, "{parsed}");
        assert_eq!(queries[0]["target"], "sym.imp.puts");
        assert_eq!(queries[0]["depth"], 1);
        assert_eq!(queries[1]["target"], "0x401136");
        assert_eq!(queries[1]["depth"], 2);
        assert_eq!(queries[2]["target"], "0x404010");
        assert_eq!(queries[2]["depth"], 2);

        // Every hop in the single bin_xrefs call shared the exact same zword --store directory.
        let lines: Vec<String> = std::fs::read_to_string(&stores_log).unwrap().lines().map(str::to_string).collect();
        let stores: BTreeSet<&str> = lines.iter().filter_map(|l| l.split_once('|').map(|(_, s)| s)).collect();
        assert_eq!(stores.len(), 1, "expected one shared store per BFS call: {lines:?}");

        // Partial failure on hop 2 retains hop 1 and stderr, stays graded analysis.
        let r = env.call("bin_xrefs", json!({"path": path, "target": "fail_hop", "depth": 2})).await;
        assert_eq!(r.status, ToolStatus::Error, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        let err_doc: Value = serde_json::from_str(&env.stored(&r)).unwrap();
        assert_eq!(err_doc["completed_queries"].as_array().unwrap().len(), 1);
        assert_eq!(err_doc["failed_target"], "0x402100");
        assert!(err_doc["backend_output"].as_str().unwrap().contains("fatal parse failure"));
    }

    #[tokio::test]
    async fn rizin_fallback_still_works_for_decompile_and_xrefs() {
        let mut env = crate::testutil::env();
        let target_bin = env.ctx.workspace.join("sample.elf");
        std::fs::write(&target_bin, b"\x7fELF fake binary payload").unwrap();
        let fakebin = env.ctx.workspace.join("fakebin");
        write_exe(
            &fakebin,
            "rizin",
            r#"#!/bin/sh
cmd=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-c" ]; then
    cmd="$2"; shift 2
  else
    shift
  fi
done
case "$cmd" in
  "pdg @"*)
    printf 'int rizin_main(void) { return 7; }\n'
    ;;
  "axtj @"*)
    printf '[{"from":4198656,"type":"CALL"}]\n'
    ;;
  *)
    exit 1
    ;;
esac
"#,
        );
        set_path(&mut env, &[&fakebin, Path::new("/usr/bin"), Path::new("/bin")]);
        let path = target_bin.to_string_lossy().into_owned();

        let r = env.call("bin_decompile", json!({"path": path, "symbol_or_addr": "main"})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        assert_eq!(r.meta["analysis_backend"], "rizin");
        assert!(r.text.contains("rizin_main"), "{}", r.text);

        let r = env.call("bin_xrefs", json!({"path": path, "target": "main", "depth": 1})).await;
        assert_eq!(r.status, ToolStatus::Ok, "{}", r.text);
        assert_eq!(grade(&r), Some("analysis"));
        assert_eq!(r.meta["analysis_backend"], "rizin");
        let parsed: Value = serde_json::from_str(&env.stored(&r)).unwrap();
        assert_eq!(parsed["backend"], "rizin");
        assert_eq!(parsed["queries"][0]["references"][0]["from"], 4198656);
    }

    /// Under production macOS Seatbelt (including `strict_reads = true`), `zword` must be able to:
    /// - `open(O_RDONLY | O_DIRECTORY)` every ancestor of `--store` and `ZWORD_STATE_DIR` (matching
    ///   `zword`'s `macos_path_trust::admit_original_path` check),
    /// - read the staged input inside `<ferret_home>/sessions/<id>/analysis/`,
    /// - write inside its ephemeral scratch dir — while `<ferret_home>` stays unlisted, `<workspace>`
    ///   stays unwritable, outbound network stays denied, repeated calls hit `binary_cache`, and the
    ///   ephemeral scratch dir is removed after the call.
    #[tokio::test]
    async fn zword_runs_in_offline_seatbelt_with_ancestor_readable_store_and_caches_results() {
        use ferret_core::config::{SandboxCfg, SandboxMode, ToolsCfg};
        if !Path::new("/usr/bin/sandbox-exec").exists() || !Path::new("/usr/bin/python3").exists() {
            return;
        }
        for strict_reads in [false, true] {
            let fakebin_dir = tempfile::tempdir().unwrap();
            let fakebin = fakebin_dir.path().canonicalize().unwrap();
            let mut env = crate::testutil::env_prod(
                ToolsCfg::default(),
                SandboxCfg {
                    mode: SandboxMode::Seatbelt,
                    strict_reads,
                    extra_readable: if strict_reads {
                        vec![fakebin.to_string_lossy().into_owned()]
                    } else {
                        Vec::new()
                    },
                    ..SandboxCfg::default()
                },
            );
            let ferret_home = env.dir.path().canonicalize().unwrap().join("home");
            let ws = env.ctx.workspace.clone();
            let target_bin = ws.join("target.bin");
            std::fs::write(&target_bin, b"STAGED-ELF-PAYLOAD").unwrap();
            let calls_marker = ws.join("should-not-be-writable.txt");
            let script = format!(
                r#"#!/usr/bin/python3
import json, os, socket, sys

args = sys.argv[1:]
assert args[0] == "decompile", args
staged = args[1]
store = args[args.index("--store") + 1]
state = os.environ["ZWORD_STATE_DIR"]

# 1. Every ancestor of --store and ZWORD_STATE_DIR must open O_RDONLY|O_DIRECTORY (macos_path_trust).
for root in (store, state):
    parts = os.path.abspath(root).split("/")[1:]
    cur = ""
    for p in [""] + parts:
        cur = "/" if p == "" else os.path.join(cur, p)
        fd = os.open(cur, os.O_RDONLY | os.O_DIRECTORY)
        os.close(fd)

# 2. Store and state are writable; workspace is NOT writable.
with open(os.path.join(store, "ok"), "w") as f:
    f.write("ok")
with open(os.path.join(state, "key"), "w") as f:
    f.write("ok")
try:
    with open({ws_marker:?}, "w") as f:
        f.write("escape")
    sys.exit("workspace was writable!")
except PermissionError:
    pass

# 3. Staged input in <ferret_home>/sessions/<id>/analysis is readable; <ferret_home> itself is NOT.
with open(staged, "rb") as f:
    assert f.read() == b"STAGED-ELF-PAYLOAD"
try:
    fd = os.open({ferret_home:?}, os.O_RDONLY | os.O_DIRECTORY)
    os.close(fd)
    sys.exit("ferret_home was readable!")
except PermissionError:
    pass

# 4. Network is strictly offline (even loopback bind/connect is denied).
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.close()
    sys.exit("network bind succeeded in offline analysis sandbox!")
except PermissionError:
    pass

print(json.dumps({{
    "status": "complete",
    "address": "0x1000",
    "function": {{"name": "main", "address": "0x1000"}},
    "pseudocode": "int main(void) {{ /* store=" + store + " */ return 0; }}\n",
}}))
"#,
                ws_marker = calls_marker.to_string_lossy(),
                ferret_home = ferret_home.to_string_lossy(),
            );
            write_exe(&fakebin, "zword", &script);
            set_path(&mut env, &[&fakebin, Path::new("/usr/bin"), Path::new("/bin")]);
            let p = target_bin.to_string_lossy().into_owned();

            let r1 = env.call("bin_decompile", json!({"path": p, "symbol_or_addr": "main"})).await;
            assert_eq!(r1.status, ToolStatus::Ok, "strict_reads={strict_reads}: {}", r1.text);
            assert_eq!(grade(&r1), Some("analysis"));
            assert!(r1.text.contains("enforced (offline)"), "{}", r1.text);

            // Verify ephemeral scratch root was cleaned up after the call.
            let body1 = env.stored(&r1);
            let store_path = body1.split("store=").nth(1).unwrap().split(" */").next().unwrap();
            assert!(!Path::new(store_path).exists(), "scratch store leaked: {store_path}");

            // Replace zword with a failing stub to prove the second call hits binary_cache.
            write_exe(&fakebin, "zword", "#!/bin/sh\nexit 99\n");
            let r2 = env.call("bin_decompile", json!({"path": p, "symbol_or_addr": "main"})).await;
            assert_eq!(r2.status, ToolStatus::Ok, "cache hit expected (strict_reads={strict_reads}): {}", r2.text);
            assert_eq!(env.stored(&r2), body1);
        }
    }
}
