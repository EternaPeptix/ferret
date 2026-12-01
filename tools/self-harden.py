#!/usr/bin/env python3
"""Ferret-on-Ferret self-hardening audit runner and planner.

Zero-dependency Python 3 CLI modeled after `tools/security-eval.py`.
Defines Ferret's high-value internal security boundaries, maps `git diff`
changes to affected surfaces, generates deterministic `ferret target` +
`ferret run --pack vr` / `ferret watch` + `ferret sarif` audit plans
(`--dry-run`, no live model required), and optionally executes an audit wave
through the `ferret` CLI (`--run`).
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Iterable, Sequence


TARGET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@^~:-]+$")
SESSION_ID_RE = re.compile(r"\b(s-[A-Za-z0-9_-]+)\b")

IGNORED_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".ferret",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".next",
    ".nuxt",
    ".cache",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "coverage",
    ".turbo",
})

SOURCE_EXTENSIONS: frozenset[str] = frozenset({
    ".rs",
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".cxx",
    ".hh",
    ".hpp",
    ".sh",
    ".bash",
    ".zsh",
    ".sql",
    ".toml",
    ".yaml",
    ".yml",
    ".html",
    ".htm",
    ".xml",
    ".proto",
    ".graphql",
    ".gql",
    ".tf",
    ".hcl",
})

SOURCE_FILENAMES: frozenset[str] = frozenset({
    "Dockerfile",
    "Containerfile",
    "Makefile",
    "GNUmakefile",
    "Justfile",
    "Jenkinsfile",
    "CMakeLists.txt",
})

LOCK_FILENAMES: frozenset[str] = frozenset({
    "cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "gemfile.lock",
    "composer.lock",
    "go.sum",
    "flake.lock",
})


@dataclass(frozen=True)
class AuditSurface:
    name: str
    title: str
    prefixes: tuple[str, ...]
    key_files: tuple[str, ...]
    risk_areas: tuple[str, ...]
    focus: str


SURFACES: tuple[AuditSurface, ...] = (
    AuditSurface(
        name="ferret-net",
        title="Egress proxy, network scope enforcement, TLS interception, and capture redaction",
        prefixes=("crates/ferret-net/",),
        key_files=(
            "crates/ferret-net/src/proxy.rs",
            "crates/ferret-net/src/policy.rs",
            "crates/ferret-net/src/capture.rs",
            "crates/ferret-net/src/inject.rs",
            "crates/ferret-net/src/rewrite.rs",
            "crates/ferret-net/src/tls.rs",
            "crates/ferret-net/src/analyze.rs",
        ),
        risk_areas=(
            "scope_bypass",
            "dns_rebinding_or_private_ip_ssrf",
            "credential_injection_leak",
            "redaction_bypass",
            "http_framing_or_rewrite_smuggling",
        ),
        focus=(
            "Audit HTTP/CONNECT request parsing, host/IP/CIDR scope and exclude enforcement, "
            "resolved-IP private-network denial, credential injection host isolation, live rewrite "
            "framing, and post-redaction capture/analysis to ensure no scope bypass or secret leak."
        ),
    ),
    AuditSurface(
        name="ferret-tools",
        title="OS sandbox (Seatbelt & Bubblewrap), box container controller, process reaping, and execution guards",
        prefixes=("crates/ferret-tools/",),
        key_files=(
            "crates/ferret-tools/src/capabilities.rs",
            "crates/ferret-tools/src/sandbox.rs",
            "crates/ferret-tools/src/proc.rs",
            "crates/ferret-tools/src/bash.rs",
            "crates/ferret-tools/src/boxctl.rs",
            "crates/ferret-tools/src/boxfs.rs",
            "crates/ferret-tools/src/files.rs",
            "crates/ferret-tools/src/fstools.rs",
            "crates/ferret-tools/src/http.rs",
            "crates/ferret-tools/src/mcp.rs",
            "crates/ferret-tools/src/oast.rs",
            "crates/ferret-tools/src/mail.rs",
        ),
        risk_areas=(
            "sandbox_escape",
            "offline_mode_network_bypass",
            "python_shadowing_or_implicit_code_exec",
            "orphan_process_persistence",
            "credential_store_exposure",
            "container_firewall_or_seccomp_bypass",
            "path_traversal_or_symlink_escape",
            "command_guard_bypass",
        ),
        focus=(
            "Audit macOS Seatbelt and Linux Bubblewrap confinement profiles (including zero-network "
            "`bash {offline: true}` isolation and fail-closed enforcement), `PYTHONSAFEPATH=1`/"
            "`PYTHONDONTWRITEBYTECODE=1` injection across sandbox and `[box]`, foreground PGID "
            "orphan-process reaping (`proc.rs`), offensive `command_guard` artifact-execution hygiene "
            "(`capabilities.rs`), pinned descriptor mounts, credential-store hiding, Docker boxctl "
            "iptables/seccomp isolation, file tool symlink/path checks, and tool-output secret redaction."
        ),
    ),
    AuditSurface(
        name="ferret-core",
        title="Prompt-boundary tagsafe escaping, output sanitization, credential store, and sealed journal",
        prefixes=("crates/ferret-core/",),
        key_files=(
            "crates/ferret-core/src/tagsafe.rs",
            "crates/ferret-core/src/sanitize.rs",
            "crates/ferret-core/src/creds.rs",
            "crates/ferret-core/src/journal.rs",
            "crates/ferret-core/src/ledger.rs",
            "crates/ferret-core/src/security_state.rs",
            "crates/ferret-core/src/sarif.rs",
            "crates/ferret-core/src/target.rs",
            "crates/ferret-core/src/config.rs",
        ),
        risk_areas=(
            "prompt_delimiter_injection",
            "secret_sanitization_bypass",
            "credential_file_permissions_or_symlink",
            "journal_integrity_or_staleness_traversal",
            "evidence_grade_confusion",
        ),
        focus=(
            "Audit tagsafe tag/fence escaping, default-on secret scrubbing in SARIF/HAR/advisories, "
            "0600 O_NOFOLLOW key/credential loading, sealed hash-chained journal folding, guard-staleness "
            "workspace path containment, and EvidenceGrade::Run verification boundaries."
        ),
    ),
    AuditSurface(
        name="ferret-daemon",
        title="Daemon HTTP auth, Host/Origin CSRF gates, file view confinement, and Signal guest isolation",
        prefixes=("crates/ferret-daemon/",),
        key_files=(
            "crates/ferret-daemon/src/auth.rs",
            "crates/ferret-daemon/src/api.rs",
            "crates/ferret-daemon/src/fsview.rs",
            "crates/ferret-daemon/src/upload.rs",
            "crates/ferret-daemon/src/signal.rs",
            "crates/ferret-daemon/src/signal_guests.rs",
            "crates/ferret-daemon/src/serve.rs",
            "crates/ferret-daemon/src/watch.rs",
        ),
        risk_areas=(
            "auth_or_csrf_bypass",
            "rate_limit_or_login_code_abuse",
            "workspace_file_or_upload_traversal",
            "signal_sender_spoofing_or_guest_escape",
        ),
        focus=(
            "Audit loopback Host/Origin CSRF middleware, constant-time bearer/login-code auth and "
            "rate limiting, healthz proof-of-possession, fsview/upload path containment, and Signal "
            "owner allowlists and isolated guest chat boundaries."
        ),
    ),
)

SURFACES_BY_NAME: dict[str, AuditSurface] = {s.name: s for s in SURFACES}


def default_workspace() -> Path:
    return Path(__file__).resolve().parent.parent


def validate_target_name(name: str) -> str:
    clean = name.strip()
    if not TARGET_NAME_RE.match(clean):
        raise ValueError(
            f"invalid target name {name!r}: use 1-64 characters of lowercase a-z, 0-9, '-' or '_' starting with a-z/0-9"
        )
    return clean


def validate_git_ref(ref: str) -> str:
    clean = ref.strip()
    if not clean or clean.startswith("-") or ".." in clean and "..." not in clean and clean.startswith(".."):
        raise ValueError(f"invalid git ref {ref!r}")
    if not SAFE_GIT_REF_RE.match(clean):
        raise ValueError(f"invalid git ref {ref!r}: contains disallowed characters")
    return clean


def normalize_rel_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def is_source_file(path: Path) -> bool:
    name = path.name
    lower = name.lower()
    if lower in LOCK_FILENAMES or lower.endswith((".lock", ".min.js", ".min.mjs", ".min.css")):
        return False
    if name in SOURCE_FILENAMES:
        return True
    return path.suffix.lower() in SOURCE_EXTENSIONS


def enumerate_surface_files(workspace: Path, surface: AuditSurface) -> list[str]:
    """Enumerate sorted canonical workspace-relative source files for `surface` without following symlinks."""
    if not workspace.is_dir():
        return []
    canon_root = workspace.resolve()
    found: set[str] = set()

    for prefix in surface.prefixes:
        clean_prefix = normalize_rel_path(prefix).rstrip("/")
        if not clean_prefix:
            continue
        base = canon_root / clean_prefix
        if not base.exists() or base.is_symlink():
            continue
        try:
            canon_base = base.resolve()
            canon_base.relative_to(canon_root)
        except (OSError, ValueError):
            continue
        if canon_base.is_file():
            if is_source_file(canon_base):
                found.add(canon_base.relative_to(canon_root).as_posix())
            continue
        for root, dirs, files in os.walk(canon_base, topdown=True, followlinks=False):
            root_path = Path(root)
            dirs[:] = sorted(
                d for d in dirs if d not in IGNORED_DIR_NAMES and not (root_path / d).is_symlink()
            )
            for fname in sorted(files):
                fpath = root_path / fname
                if fpath.is_symlink() or not is_source_file(fpath):
                    continue
                try:
                    canon_file = fpath.resolve()
                    rel = canon_file.relative_to(canon_root).as_posix()
                except (OSError, ValueError):
                    continue
                found.add(rel)

    for rel_key in surface.key_files:
        clean_key = normalize_rel_path(rel_key)
        candidate = canon_root / clean_key
        if candidate.is_symlink() or not candidate.is_file() or not is_source_file(candidate):
            continue
        try:
            rel = candidate.resolve().relative_to(canon_root).as_posix()
        except (OSError, ValueError):
            continue
        found.add(rel)

    return sorted(found)


def compute_surface_scope_files(
    workspace: Path,
    surfaces: Sequence[AuditSurface],
    matched_files: dict[str, list[str]] | None = None,
) -> dict[str, list[str]]:
    """Compute exact per-surface in-scope source files from `workspace` (falling back to key files when absent)."""
    out: dict[str, list[str]] = {}
    has_ws = workspace.is_dir()
    for surface in surfaces:
        if has_ws:
            out[surface.name] = enumerate_surface_files(workspace, surface)
        else:
            fallback = set(surface.key_files)
            if matched_files and surface.name in matched_files:
                fallback.update(matched_files[surface.name])
            out[surface.name] = sorted(fallback)
    return out


def select_surfaces_for_files(
    changed_files: Iterable[str],
    allowed_names: Sequence[str] | None = None,
) -> tuple[list[AuditSurface], dict[str, list[str]]]:
    """Return surfaces touched by `changed_files` and per-surface matched files."""
    if allowed_names:
        candidates = resolve_named_surfaces(allowed_names)
    else:
        candidates = list(SURFACES)

    matched: dict[str, list[str]] = {s.name: [] for s in candidates}
    seen: dict[str, set[str]] = {s.name: set() for s in candidates}
    for raw in changed_files:
        rel = normalize_rel_path(raw)
        if not rel:
            continue
        for surface in candidates:
            if any(rel.startswith(prefix) for prefix in surface.prefixes) or rel in surface.key_files:
                if rel not in seen[surface.name]:
                    seen[surface.name].add(rel)
                    matched[surface.name].append(rel)

    selected = [s for s in candidates if matched[s.name]]
    matched_nonempty = {s.name: sorted(matched[s.name]) for s in selected}
    return selected, matched_nonempty


def resolve_named_surfaces(names: Sequence[str]) -> list[AuditSurface]:
    out: list[AuditSurface] = []
    seen: set[str] = set()
    for raw in names:
        key = raw.strip()
        if key not in SURFACES_BY_NAME:
            known = ", ".join(s.name for s in SURFACES)
            raise ValueError(f"unknown surface {raw!r}; choose from: {known}")
        if key not in seen:
            seen.add(key)
            out.append(SURFACES_BY_NAME[key])
    return out


def git_changed_files(workspace: Path, diff_base: str) -> list[str]:
    ref = validate_git_ref(diff_base)
    proc = subprocess.run(
        ["git", "-C", str(workspace), "diff", "--name-only", ref, "--"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"git diff against {ref!r} failed: {detail}")
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def git_head_sha(workspace: Path) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(workspace), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def build_audit_prompt(
    surfaces: Sequence[AuditSurface],
    matched_files: dict[str, list[str]],
    diff_base: str | None = None,
    surface_files: dict[str, list[str]] | None = None,
) -> str:
    resolved_files: dict[str, list[str]] = {}
    for s in surfaces:
        if surface_files is not None and s.name in surface_files:
            resolved_files[s.name] = list(surface_files[s.name])
        else:
            resolved_files[s.name] = sorted(set(s.key_files) | set(matched_files.get(s.name) or []))
    total_in_scope = sum(len(resolved_files[s.name]) for s in surfaces)

    lines: list[str] = [
        "Self-hardening security audit of the Ferret workspace (authorized local code audit; do not attempt outbound network access).",
        "Goal: find real, concrete security flaws (auth/CSRF bypass, sandbox/container escape, scope bypass, path traversal, prompt-delimiter injection, or secret leakage) with reproducible Rust test or PoC evidence, and record structured findings (`finding_record`) and per-(surface, risk_area) coverage (`coverage_record`, anchoring `ruled_out` entries to concrete `control` and `location`).",
        f"Scope denominator: {total_in_scope} in-scope source file(s) across {len(surfaces)} audit surface(s). Track inspection progress against this exact denominator and do not conclude early after sampling only a few files.",
    ]
    if diff_base:
        lines.append(f"Diff trigger: changes since git ref `{diff_base}`.")
    lines.append("")
    lines.append("Mandatory deterministic first-pass sweep (run BEFORE manual file-by-file diving):")
    lines.append(
        "1. Run a deterministic ripgrep/AST sink enumeration pass across every in-scope surface directory "
        "(`grep`, `rg`, or a local AST/regex sweep script) covering high-risk security sinks for the risk areas below "
        "(e.g., `unsafe`, `Command::new`, `canonicalize`, `symlink`, `OpenOptions`, `redact`, `allow`, `deny`, "
        "`Authorization`, `Origin`, `Host`, `deserialize`, `exec`, `eval`)."
    )
    lines.append(
        "2. Persist the enumerated candidate inventory into mission state via `security_ingest` (for structured "
        "scanner/spec outputs) or a structured `note` / `plan` checklist before manually diving into individual files."
    )
    lines.append(
        "3. Work systematically through the narrow-goal file list below against the exact scope denominator and "
        "record per-(surface, risk_area) dispositions (`coverage_record` / `coverage_update`) before calling `finish`."
    )
    lines.append("")
    lines.append("Audit surfaces in scope:")
    for s in surfaces:
        in_scope = resolved_files[s.name]
        lines.append(f"- {s.name} ({len(in_scope)} in-scope source files): {s.title}")
        lines.append(f"  Focus: {s.focus}")
        lines.append(f"  Risk areas: {', '.join(s.risk_areas)}")
        changed = matched_files.get(s.name) or []
        if changed:
            shown = changed[:20]
            more = f" (+{len(changed) - len(shown)} more)" if len(changed) > len(shown) else ""
            lines.append(f"  Changed files ({len(changed)}): {', '.join(shown)}{more}")
        if in_scope:
            shown_scope = in_scope[:40]
            more_scope = f" (+{len(in_scope) - len(shown_scope)} more)" if len(in_scope) > len(shown_scope) else ""
            lines.append(f"  In-scope files ({len(in_scope)}): {', '.join(shown_scope)}{more_scope}")
        else:
            lines.append(f"  Key files: {', '.join(s.key_files)}")
    lines.append("")
    lines.append(
        "Verification rule: substantiate every finding with attested local test/command execution (`EvidenceGrade::Run`), "
        "record dead ends with failed assumptions so follow-up waves do not repeat them, and never include real secrets in findings or notes."
    )
    return "\n".join(lines)


def build_plan(
    *,
    workspace: Path,
    target: str,
    pack: str,
    mode: str,
    surfaces: Sequence[AuditSurface],
    matched_files: dict[str, list[str]],
    sarif_out: Path,
    ferret_bin: str = "ferret",
    model: str | None = None,
    max_steps: int | None = None,
    diff_base: str | None = None,
    commit: str | None = None,
) -> dict:
    target = validate_target_name(target)
    if mode not in ("run", "watch"):
        raise ValueError(f"unsupported mode {mode!r}; expected 'run' or 'watch'")
    if not pack.strip():
        raise ValueError("pack must be non-empty")

    surface_names = [s.name for s in surfaces]
    surface_files = compute_surface_scope_files(workspace, surfaces, matched_files)
    total_in_scope_files = sum(len(surface_files[s.name]) for s in surfaces)
    notes = f"Ferret self-hardening audit ({', '.join(surface_names)})" if surface_names else "Ferret self-hardening audit"
    target_cmd = [ferret_bin, "target", "add", target, "--notes", notes]

    prompt = (
        build_audit_prompt(surfaces, matched_files, diff_base=diff_base, surface_files=surface_files)
        if surfaces
        else ""
    )

    if mode == "watch":
        audit_cmd = [
            ferret_bin,
            "watch",
            "--target",
            target,
            "-w",
            str(workspace),
            "--pack",
            pack,
            "--once",
        ]
        if diff_base:
            audit_cmd.append("--on-git-change")
        if model:
            audit_cmd.extend(["--model", model])
    else:
        audit_cmd = [
            ferret_bin,
            "run",
            "--pack",
            pack,
            "--target",
            target,
            "-w",
            str(workspace),
            "--title",
            f"self-harden: {', '.join(surface_names)}" if surface_names else "self-harden",
        ]
        if model:
            audit_cmd.extend(["--model", model])
        if max_steps is not None and max_steps > 0:
            audit_cmd.extend(["--max-steps", str(max_steps)])
        audit_cmd.append(prompt)

    sarif_cmd = [ferret_bin, "sarif", "last", "-o", str(sarif_out)]
    if commit:
        sarif_cmd.extend(["--commit", commit])

    return {
        "workspace": str(workspace),
        "target": target,
        "pack": pack,
        "mode": mode,
        "diff_base": diff_base,
        "commit": commit,
        "sarif_out": str(sarif_out),
        "total_in_scope_files": total_in_scope_files,
        "surfaces": [
            {
                "name": s.name,
                "title": s.title,
                "key_files": list(s.key_files),
                "risk_areas": list(s.risk_areas),
                "changed_files": matched_files.get(s.name, []),
                "in_scope_files": surface_files[s.name],
                "in_scope_file_count": len(surface_files[s.name]),
            }
            for s in surfaces
        ],
        "skipped": len(surfaces) == 0,
        "prompt": prompt,
        "commands": {
            "target_ensure": target_cmd,
            "audit": audit_cmd,
            "sarif_export": sarif_cmd,
        },
        "shell_preview": {
            "target_ensure": shlex.join(target_cmd),
            "audit": shlex.join(audit_cmd),
            "sarif_export": shlex.join(sarif_cmd),
        },
    }


def extract_session_id(stderr_text: str, stdout_text: str = "") -> str | None:
    for line in stderr_text.splitlines():
        line_s = line.strip()
        if line_s.startswith("session "):
            match = SESSION_ID_RE.search(line_s)
            if match:
                return match.group(1)
    for text in (stdout_text, stderr_text):
        match = SESSION_ID_RE.search(text)
        if match:
            return match.group(1)
    return None


def execute_plan(plan: dict, runner=subprocess.run) -> dict:
    """Execute a generated self-hardening plan via the `ferret` CLI."""
    if plan["skipped"]:
        return {
            "executed": False,
            "skipped": True,
            "reason": "No Ferret security surfaces matched the diff.",
            "session": None,
            "sarif_out": None,
        }

    ferret_bin = plan["commands"]["target_ensure"][0]
    target = plan["target"]

    # Ensure target exists (idempotent check via `ferret target show <target>`).
    show_proc = runner(
        [ferret_bin, "target", "show", target],
        capture_output=True,
        text=True,
        check=False,
    )
    target_created = False
    if show_proc.returncode != 0:
        add_proc = runner(
            plan["commands"]["target_ensure"],
            capture_output=True,
            text=True,
            check=False,
        )
        if add_proc.returncode != 0:
            err = add_proc.stderr.strip() or add_proc.stdout.strip() or f"exit {add_proc.returncode}"
            raise RuntimeError(f"failed to create target {target!r}: {err}")
        target_created = True

    audit_proc = runner(
        plan["commands"]["audit"],
        capture_output=True,
        text=True,
        check=False,
    )
    session_id = extract_session_id(audit_proc.stderr or "", audit_proc.stdout or "")
    if audit_proc.returncode not in (0, 2):
        err = audit_proc.stderr.strip() or audit_proc.stdout.strip() or f"exit {audit_proc.returncode}"
        raise RuntimeError(f"audit wave failed (exit {audit_proc.returncode}): {err}")

    sarif_cmd = list(plan["commands"]["sarif_export"])
    if session_id and len(sarif_cmd) >= 3 and sarif_cmd[2] == "last":
        sarif_cmd[2] = session_id

    sarif_proc = runner(
        sarif_cmd,
        capture_output=True,
        text=True,
        check=False,
    )
    if sarif_proc.returncode != 0:
        err = sarif_proc.stderr.strip() or sarif_proc.stdout.strip() or f"exit {sarif_proc.returncode}"
        raise RuntimeError(f"SARIF export failed: {err}")

    return {
        "executed": True,
        "skipped": False,
        "target_created": target_created,
        "audit_exit_code": audit_proc.returncode,
        "session": session_id or "last",
        "sarif_out": plan["sarif_out"],
    }


def format_surfaces_text(surfaces: Sequence[AuditSurface], workspace: Path | None = None) -> str:
    lines: list[str] = []
    for s in surfaces:
        count_suffix = ""
        if workspace is not None and workspace.is_dir():
            count_suffix = f" ({len(enumerate_surface_files(workspace, s))} in-scope files)"
        lines.append(f"{s.name}{count_suffix}  {s.title}")
        lines.append(f"  key files: {', '.join(s.key_files)}")
        lines.append(f"  risk areas: {', '.join(s.risk_areas)}")
    return "\n".join(lines) + "\n"


def format_plan_text(plan: dict) -> str:
    lines: list[str] = [
        f"Ferret self-hardening plan (mode={plan['mode']}, pack={plan['pack']}, target={plan['target']})",
        f"workspace: {plan['workspace']}",
    ]
    if plan["diff_base"]:
        lines.append(f"diff_base: {plan['diff_base']}")
    if plan["skipped"]:
        lines.append("surfaces: none affected (skipping wave)")
        return "\n".join(lines) + "\n"
    names = ", ".join(s["name"] for s in plan["surfaces"])
    lines.append(f"surfaces: {names}")
    lines.append(f"in-scope source files: {plan.get('total_in_scope_files', 0)} total")
    for s in plan["surfaces"]:
        lines.append(f"  {s['name']}: {s.get('in_scope_file_count', 0)} in-scope files")
        if s["changed_files"]:
            lines.append(f"  {s['name']} changed: {', '.join(s['changed_files'])}")
    lines.append("")
    lines.append("Commands:")
    lines.append(f"  1. {plan['shell_preview']['target_ensure']}")
    lines.append(f"  2. {plan['shell_preview']['audit']}")
    lines.append(f"  3. {plan['shell_preview']['sarif_export']}")
    return "\n".join(lines) + "\n"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Ferret-on-Ferret self-hardening audit planner and runner."
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--list-surfaces",
        action="store_true",
        help="List defined Ferret security audit surfaces and exit.",
    )
    action.add_argument(
        "--dry-run",
        action="store_true",
        help="Generate and print the exact ferret target/run/watch/sarif plan without executing (default).",
    )
    action.add_argument(
        "--run",
        action="store_true",
        help="Execute the audit wave via the `ferret` CLI and export SARIF.",
    )
    parser.add_argument(
        "--surface",
        action="append",
        default=[],
        metavar="NAME",
        help="Restrict audit to named surface(s); repeatable.",
    )
    parser.add_argument(
        "--diff-base",
        metavar="GIT_REF",
        help="Select only security surfaces affected by `git diff <GIT_REF>`.",
    )
    parser.add_argument(
        "--target",
        default="ferret-self-harden",
        help="Ferret target name (default: ferret-self-harden).",
    )
    parser.add_argument(
        "-w",
        "--workspace",
        type=Path,
        default=default_workspace(),
        help="Path to the Ferret repository workspace (default: repo root).",
    )
    parser.add_argument(
        "--pack",
        default="vr",
        help="Ferret pack to run (default: vr).",
    )
    parser.add_argument(
        "--mode",
        choices=("run", "watch"),
        default="run",
        help="Use `ferret run` (default) or `ferret watch --once` for the audit wave.",
    )
    parser.add_argument(
        "--model",
        help="Optional model profile passed to `ferret run` / `ferret watch`.",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=None,
        help="Optional --max-steps budget for `ferret run`.",
    )
    parser.add_argument(
        "--sarif-out",
        type=Path,
        default=None,
        help="Output path for exported SARIF 2.1.0 report (default: <workspace>/target/self-harden/findings.sarif).",
    )
    parser.add_argument(
        "--ferret-bin",
        default="ferret",
        help="Path to the `ferret` CLI binary (default: ferret).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)

    if args.list_surfaces:
        selected = resolve_named_surfaces(args.surface) if args.surface else list(SURFACES)
        workspace = args.workspace.resolve()
        if args.json:
            payload = []
            for s in selected:
                item = asdict(s)
                files = enumerate_surface_files(workspace, s)
                item["in_scope_files"] = files
                item["in_scope_file_count"] = len(files)
                payload.append(item)
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            sys.stdout.write(format_surfaces_text(selected, workspace=workspace))
        return 0

    try:
        workspace = args.workspace.resolve()
        sarif_out = args.sarif_out.resolve() if args.sarif_out else (workspace / "target" / "self-harden" / "findings.sarif")
        matched_files: dict[str, list[str]] = {}
        if args.diff_base:
            changed = git_changed_files(workspace, args.diff_base)
            surfaces, matched_files = select_surfaces_for_files(changed, allowed_names=args.surface or None)
        else:
            surfaces = resolve_named_surfaces(args.surface) if args.surface else list(SURFACES)

        commit = git_head_sha(workspace)
        plan = build_plan(
            workspace=workspace,
            target=args.target,
            pack=args.pack,
            mode=args.mode,
            surfaces=surfaces,
            matched_files=matched_files,
            sarif_out=sarif_out,
            ferret_bin=args.ferret_bin,
            model=args.model,
            max_steps=args.max_steps,
            diff_base=args.diff_base,
            commit=commit,
        )

        if args.run:
            result = execute_plan(plan)
            if args.json:
                sys.stdout.write(json.dumps({"plan": plan, "result": result}, indent=2) + "\n")
            elif result["skipped"]:
                sys.stdout.write(f"skipped: {result['reason']}\n")
            else:
                sys.stdout.write(
                    f"self-harden wave complete (session={result['session']}, exit={result['audit_exit_code']}, sarif={result['sarif_out']})\n"
                )
            return 0

        # Default or explicit --dry-run
        if args.json:
            sys.stdout.write(json.dumps(plan, indent=2) + "\n")
        else:
            sys.stdout.write(format_plan_text(plan))
        return 0
    except (ValueError, RuntimeError, OSError) as err:
        sys.stderr.write(f"self-harden: {err}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
