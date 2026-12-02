# Self-Hardening Loop ("Ferret on Ferret")

`tools/self-harden.py` runs bounded, diff-triggered or full security audits of Ferret's own security-critical crates using Ferret's `vr` pack and SARIF 2.1.0 export.

## Audit surfaces

The runner defines four internal security boundaries:

| Surface | Primary paths | Security focus |
| --- | --- | --- |
| `ferret-net` | `crates/ferret-net/src/{proxy,policy,capture,inject,rewrite,tls,analyze}.rs` | Egress proxy parsing, host/IP/CIDR scope and exclude enforcement, private-IP denial, credential injection isolation, live rewrite framing, post-redaction capture |
| `ferret-tools` | `crates/ferret-tools/src/{capabilities,sandbox,proc,bash,boxctl,boxfs,files,fstools,http,mcp,oast,mail}.rs` | Seatbelt & Bubblewrap confinement (including zero-network `bash {offline: true}`), `PYTHONSAFEPATH=1`/`PYTHONDONTWRITEBYTECODE=1` injection, foreground PGID orphan reaping (`proc.rs`), offensive `command_guard` artifact-execution rules (`capabilities.rs`), pinned descriptor mounts, credential-store hiding, Docker `boxctl` firewall/seccomp isolation, path traversal guards |
| `ferret-core` | `crates/ferret-core/src/{tagsafe,sanitize,creds,journal,ledger,security_state,sarif,target,config}.rs` | Prompt-boundary `tagsafe` escaping, default-on secret scrubbing, `0600`/`O_NOFOLLOW` key loading, sealed journal folding, guard-staleness path containment, `EvidenceGrade::Run` boundaries |
| `ferret-daemon` | `crates/ferret-daemon/src/{auth,api,fsview,upload,signal,signal_guests,serve,watch}.rs` | Loopback `Host`/`Origin` CSRF gates, bearer/login-code auth & rate limiting, `/healthz` proof-of-possession, workspace file/upload confinement, Signal allowlists & isolated guest chat |

List all surfaces (or emit JSON):

```sh
python3 -B tools/self-harden.py --list-surfaces
python3 -B tools/self-harden.py --list-surfaces --json
```

## Planning a wave (`--dry-run`)

`--dry-run` (the default when neither `--list-surfaces` nor `--run` is passed) prints the exact `ferret target`, `ferret run --pack vr` (or `ferret watch`), and `ferret sarif` commands without requiring a running daemon or live model:

```sh
# Full plan across all four security surfaces
python3 -B tools/self-harden.py --dry-run

# Diff-triggered plan: audit only surfaces touched since origin/main
python3 -B tools/self-harden.py --dry-run --diff-base origin/main

# Restrict to specific surfaces and emit JSON
python3 -B tools/self-harden.py --dry-run --surface ferret-daemon --surface ferret-net --json

# Plan a single `ferret watch` wave instead of `ferret run`
python3 -B tools/self-harden.py --dry-run --mode watch --diff-base HEAD~1
```

If `--diff-base` finds no modified files in any security surface, the plan marks `"skipped": true` and `--run` exits cleanly without spawning a mission.

## Source-file coverage & deterministic first-pass sweep

To counter completion bias on multi-file crates (declaring "Done" after reading only a handful of files), both the planner and the Ferret harness track exact source-file denominators:

- **Exact scope denominators (`self-harden.py`):** `--list-surfaces`, `--dry-run`, and `--json` enumerate every in-scope source file per surface (skipping `.git`, `target`, `node_modules`, `.ferret`, `__pycache__`, lockfiles, and symlinks) and embed the exact per-surface count, total denominator, and narrow-goal file list into the mission prompt (`total_in_scope_files`, `in_scope_file_count`, `in_scope_files`).
- **Mandatory deterministic first-pass sweep:** Planned mission prompts instruct the auditor to run a deterministic ripgrep/AST sink sweep across every in-scope directory and persist the candidate inventory via `security_ingest` or a structured `note`/`plan` checklist *before* manually diving into individual files.
- **Harness-tracked coverage telemetry (`ferret_core::file_coverage`):** During active security/audit sessions, `<harness-state>` renders a single factual line (`Source files read: X/Y (Z.Z%)`, counting only canonical in-workspace `read` opens separately from `grep`/`glob` discovery touches, with zero context-length or gauge leakage). At `finish`, the read-only verifier/judge receives the informational `SourceCoverageSummary` (including `files_read`, `files_matched_or_listed`, whether a deterministic sweep ran, and up to 10 sample uninspected files when coverage is low).

## Running an audit wave (`--run`)

Prerequisites:
1. Configure `~/.ferret/config.toml` with `[network] mode = "deny_all"` (local code audit needs zero outbound network access) and your local or hosted model profile.
2. Start the daemon (`ferret up`) and confirm `ferret status` shows a reachable model.

Run a bounded self-hardening wave and export SARIF 2.1.0 (sanitized by default):

```sh
python3 -B tools/self-harden.py --run --diff-base origin/main --max-steps 40
```

Or run continuously on git changes and guard-staleness invalidations with `ferret watch`:

```sh
ferret target add ferret-self-harden --notes "Ferret self-hardening audit"
ferret watch --target ferret-self-harden -w /path/to/loom --pack vr --every 6h --on-git-change --max-waves 4
```

## Counter-exploitation boundary checks

When auditing `ferret-tools` (`--surface ferret-tools`) or running diff-triggered waves against changes in `crates/ferret-tools/src/{capabilities,sandbox,proc,bash}.rs`, verify these invariants in particular:

- **`bash {offline: true}` (`Sandbox::offline`):** denies every network destination (including the session's loopback egress proxy port), strips proxy env vars, and fails closed when `[sandbox] mode = "none"` or on remote `box_exec`.
- **Python safe-path & bytecode hardening:** `PYTHONSAFEPATH=1` and `PYTHONDONTWRITEBYTECODE=1` are injected in both local sandboxed commands and `[box]` `box_exec` runs.
- **Foreground PGID orphan reaping (`Running::reap_strays`):** detached children in a foreground command's PGID are reaped with `SIGKILL` (`META_STRAY_REAPED` / `META_STRAY_REAPED_COUNT`) without affecting `background: true` jobs.
- **Offensive `command_guard` hygiene (`capabilities::check_script`):** blocks `unsafe_deserialization`, `unsafe_yaml`, `git_dumper`, and `pipe_to_shell` (`META_OPSEC_GUARD` / `META_OPSEC_REASON`) only on offensive packs (never `core`), while allowing read-only search commands.
- **Cross-worker `opsec_alert` circuit breaker (`NoteKind::OpsecAlert`):** deduplicated, secret-scrubbed, `tagsafe`-escaped `<harness kind="opsec_alert">` broadcast to active sibling workers on OPSEC guard blocks, stray reaping, or 3 denied out-of-scope egress connections, appended trailing to preserve prompt prefix caching.

## Reviewing results

Inspect verified findings and compute efficiency after any wave:

```sh
ferret findings last --verified-only
ferret findings last --coverage
ferret score last
```

The exported SARIF report defaults to `target/self-harden/findings.sarif` (gitignored) and is redacted by default via `ferret_core::sanitize`.

## Offline unit tests

```sh
python3 -B tools/self-harden.test.py
```
