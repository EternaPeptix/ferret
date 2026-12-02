"""Unit tests for tools/self-harden.py (offline, zero external dependencies)."""
from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout, redirect_stderr

SPEC = importlib.util.spec_from_file_location("self_harden", Path(__file__).with_name("self-harden.py"))
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class SelfHardenTests(unittest.TestCase):
    def test_all_four_core_security_surfaces_defined_and_files_exist(self):
        repo_root = Path(__file__).resolve().parent.parent
        names = [s.name for s in MODULE.SURFACES]
        self.assertEqual(names, ["ferret-net", "ferret-tools", "ferret-core", "ferret-daemon"])
        for surface in MODULE.SURFACES:
            self.assertTrue(surface.key_files, f"{surface.name} has no key files")
            self.assertTrue(surface.risk_areas, f"{surface.name} has no risk areas")
            for rel in surface.key_files:
                self.assertTrue((repo_root / rel).is_file(), f"missing key file {rel}")

    def test_select_surfaces_for_files_maps_diffs_accurately(self):
        surfaces, matched = MODULE.select_surfaces_for_files([
            "crates/ferret-net/src/proxy.rs",
            "crates/ferret-daemon/src/auth.rs",
            "./crates/ferret-daemon/src/signal_guests.rs",
            "docs/RUN.md",
            "README.md",
        ])
        self.assertEqual([s.name for s in surfaces], ["ferret-net", "ferret-daemon"])
        self.assertEqual(matched["ferret-net"], ["crates/ferret-net/src/proxy.rs"])
        self.assertEqual(
            matched["ferret-daemon"],
            ["crates/ferret-daemon/src/auth.rs", "crates/ferret-daemon/src/signal_guests.rs"],
        )

    def test_ferret_tools_surface_covers_counter_exploitation_boundaries(self):
        tools_surface = MODULE.SURFACES_BY_NAME["ferret-tools"]
        required_files = [
            "crates/ferret-tools/src/capabilities.rs",
            "crates/ferret-tools/src/sandbox.rs",
            "crates/ferret-tools/src/proc.rs",
            "crates/ferret-tools/src/bash.rs",
        ]
        for rel in required_files:
            self.assertIn(rel, tools_surface.key_files)
        surfaces, matched = MODULE.select_surfaces_for_files(required_files)
        self.assertEqual([s.name for s in surfaces], ["ferret-tools"])
        self.assertEqual(matched["ferret-tools"], sorted(required_files))
        for risk in ("offline_mode_network_bypass", "python_shadowing_or_implicit_code_exec", "orphan_process_persistence", "command_guard_bypass"):
            self.assertIn(risk, tools_surface.risk_areas)

    def test_select_surfaces_for_unrelated_files_returns_empty(self):
        surfaces, matched = MODULE.select_surfaces_for_files(["docs/RUN.md", "ui/style.css"])
        self.assertEqual(surfaces, [])
        self.assertEqual(matched, {})

    def test_validate_git_ref_rejects_option_injection(self):
        self.assertEqual(MODULE.validate_git_ref("HEAD~1"), "HEAD~1")
        self.assertEqual(MODULE.validate_git_ref("origin/main"), "origin/main")
        for bad in ("", "--exec=id", "-n", "main;id", "HEAD $(whoami)", "..secret"):
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                MODULE.validate_git_ref(bad)

    def test_validate_target_name(self):
        self.assertEqual(MODULE.validate_target_name("ferret-self-harden"), "ferret-self-harden")
        for bad in ("", "BadName", "../etc", "a b", "-dash"):
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                MODULE.validate_target_name(bad)

    def test_build_plan_run_and_watch_modes(self):
        ws = Path("/tmp/fake-loom")
        sarif = ws / "target/self-harden/findings.sarif"
        surfaces = MODULE.resolve_named_surfaces(["ferret-net", "ferret-core"])
        plan = MODULE.build_plan(
            workspace=ws,
            target="ferret-self-harden",
            pack="vr",
            mode="run",
            surfaces=surfaces,
            matched_files={"ferret-net": ["crates/ferret-net/src/policy.rs"]},
            sarif_out=sarif,
            model="local-qwen",
            max_steps=40,
            diff_base="HEAD~1",
            commit="abc1234",
        )
        self.assertFalse(plan["skipped"])
        self.assertEqual(plan["commands"]["target_ensure"][:4], ["ferret", "target", "add", "ferret-self-harden"])
        audit = plan["commands"]["audit"]
        self.assertEqual(audit[:5], ["ferret", "run", "--pack", "vr", "--target"])
        self.assertIn("--model", audit)
        self.assertIn("local-qwen", audit)
        self.assertIn("--max-steps", audit)
        self.assertIn("40", audit)
        self.assertIn("crates/ferret-net/src/policy.rs", plan["prompt"])
        self.assertEqual(
            plan["commands"]["sarif_export"],
            ["ferret", "sarif", "last", "-o", str(sarif), "--commit", "abc1234"],
        )

        watch_plan = MODULE.build_plan(
            workspace=ws,
            target="ferret-self-harden",
            pack="vr",
            mode="watch",
            surfaces=surfaces,
            matched_files={},
            sarif_out=sarif,
            diff_base="main",
        )
        self.assertEqual(
            watch_plan["commands"]["audit"],
            [
                "ferret",
                "watch",
                "--target",
                "ferret-self-harden",
                "-w",
                str(ws),
                "--pack",
                "vr",
                "--once",
                "--on-git-change",
            ],
        )

    def test_execute_plan_creates_target_runs_audit_and_exports_sarif(self):
        calls = []

        def fake_runner(cmd, **_kwargs):
            calls.append(cmd)
            if cmd[1:3] == ["target", "show"]:
                return types.SimpleNamespace(returncode=1, stdout="", stderr="There is no target")
            if cmd[1:3] == ["target", "add"]:
                return types.SimpleNamespace(returncode=0, stdout="target ferret-self-harden\n", stderr="")
            if cmd[1] == "run":
                return types.SimpleNamespace(returncode=0, stdout="done\n", stderr="session s-abc123\n")
            if cmd[1] == "sarif":
                return types.SimpleNamespace(returncode=0, stdout="wrote SARIF\n", stderr="")
            raise AssertionError(f"unexpected command: {cmd}")

        plan = MODULE.build_plan(
            workspace=Path("/tmp/fake-loom"),
            target="ferret-self-harden",
            pack="vr",
            mode="run",
            surfaces=MODULE.resolve_named_surfaces(["ferret-daemon"]),
            matched_files={},
            sarif_out=Path("/tmp/out.sarif"),
        )
        res = MODULE.execute_plan(plan, runner=fake_runner)
        self.assertTrue(res["executed"])
        self.assertTrue(res["target_created"])
        self.assertEqual(res["session"], "s-abc123")
        self.assertEqual(calls[3], ["ferret", "sarif", "s-abc123", "-o", "/tmp/out.sarif"])

    def test_execute_plan_skips_when_no_surfaces_selected(self):
        called = []
        plan = MODULE.build_plan(
            workspace=Path("/tmp/fake-loom"),
            target="ferret-self-harden",
            pack="vr",
            mode="run",
            surfaces=[],
            matched_files={},
            sarif_out=Path("/tmp/out.sarif"),
            diff_base="HEAD~1",
        )
        res = MODULE.execute_plan(plan, runner=lambda *a, **k: called.append(a))
        self.assertTrue(res["skipped"])
        self.assertFalse(res["executed"])
        self.assertEqual(called, [])

    def test_cli_list_surfaces_and_dry_run_with_git_diff(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = MODULE.main(["--list-surfaces", "--json"])
        self.assertEqual(rc, 0)
        listed = json.loads(out.getvalue())
        self.assertEqual(len(listed), 4)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "crates/ferret-tools/src").mkdir(parents=True)
            (repo / "crates/ferret-tools/src/sandbox.rs").write_text("// v1\n")
            (repo / "README.md").write_text("# v1\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            # Modify only ferret-tools/src/sandbox.rs
            (repo / "crates/ferret-tools/src/sandbox.rs").write_text("// v2\n")

            buf = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(err):
                rc = MODULE.main(["--dry-run", "--diff-base", "HEAD", "-w", str(repo), "--json"])
            self.assertEqual(rc, 0, err.getvalue())
            plan = json.loads(buf.getvalue())
            self.assertFalse(plan["skipped"])
            self.assertEqual([s["name"] for s in plan["surfaces"]], ["ferret-tools"])
            self.assertEqual(plan["surfaces"][0]["changed_files"], ["crates/ferret-tools/src/sandbox.rs"])
            self.assertEqual(plan["surfaces"][0]["in_scope_files"], ["crates/ferret-tools/src/sandbox.rs"])
            self.assertEqual(plan["surfaces"][0]["in_scope_file_count"], 1)
            self.assertEqual(plan["total_in_scope_files"], 1)

    def test_enumerate_surface_files_counts_real_repo_and_excludes_ignored_and_symlinks(self):
        repo_root = Path(__file__).resolve().parent.parent
        for surface in MODULE.SURFACES:
            files = MODULE.enumerate_surface_files(repo_root, surface)
            self.assertGreaterEqual(len(files), len(surface.key_files))
            for key_file in surface.key_files:
                self.assertIn(key_file, files)
            for rel in files:
                self.assertFalse(rel.startswith(("target/", ".git/", ".ferret/")))

        with tempfile.TemporaryDirectory() as outside_tmp, tempfile.TemporaryDirectory() as ws_tmp:
            outside = Path(outside_tmp)
            secret = outside / "secret.rs"
            secret.write_text("const SECRET: &str = \"x\";\n")

            ws = Path(ws_tmp)
            (ws / "crates/ferret-net/src").mkdir(parents=True)
            (ws / "crates/ferret-net/src/proxy.rs").write_text("pub fn p() {}\n")
            (ws / "crates/ferret-net/src/policy.rs").write_text("pub fn q() {}\n")
            (ws / "crates/ferret-net/target/debug").mkdir(parents=True)
            (ws / "crates/ferret-net/target/debug/gen.rs").write_text("fn g() {}\n")
            (ws / "crates/ferret-net/Cargo.lock").write_text("# lock\n")
            (ws / "crates/ferret-net/src/escape.rs").symlink_to(secret)

            net = MODULE.SURFACES_BY_NAME["ferret-net"]
            found = MODULE.enumerate_surface_files(ws, net)
            self.assertEqual(
                found,
                ["crates/ferret-net/src/policy.rs", "crates/ferret-net/src/proxy.rs"],
            )

    def test_plan_prompt_includes_exact_denominator_and_mandatory_first_pass_sweep(self):
        repo_root = Path(__file__).resolve().parent.parent
        net = MODULE.resolve_named_surfaces(["ferret-net"])
        expected_files = MODULE.enumerate_surface_files(repo_root, net[0])
        plan = MODULE.build_plan(
            workspace=repo_root,
            target="ferret-self-harden",
            pack="vr",
            mode="run",
            surfaces=net,
            matched_files={},
            sarif_out=repo_root / "target/self-harden/findings.sarif",
        )
        self.assertEqual(plan["total_in_scope_files"], len(expected_files))
        self.assertEqual(plan["surfaces"][0]["in_scope_file_count"], len(expected_files))
        self.assertEqual(plan["surfaces"][0]["in_scope_files"], expected_files)

        prompt = plan["prompt"]
        self.assertIn(f"Scope denominator: {len(expected_files)} in-scope source file(s)", prompt)
        self.assertIn(f"In-scope files ({len(expected_files)}):", prompt)
        self.assertIn("Mandatory deterministic first-pass sweep (run BEFORE manual file-by-file diving):", prompt)
        self.assertIn("security_ingest", prompt)
        self.assertIn("`note`", prompt)
        for rel in expected_files:
            self.assertIn(rel, prompt)

        text_preview = MODULE.format_plan_text(plan)
        self.assertIn(f"in-scope source files: {len(expected_files)} total", text_preview)
        self.assertIn(f"ferret-net: {len(expected_files)} in-scope files", text_preview)


if __name__ == "__main__":
    unittest.main()
