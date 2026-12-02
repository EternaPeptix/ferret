"""Regression cases for censoring/unknown-usage, pairing, playbook 2x2 invocation, and ROI gating."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("security_eval", Path(__file__).with_name("security-eval.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def row(workflow, **overrides):
    value = dict(task_id="held-out-fixture", repeat=0, workflow=workflow, settings_hash="same",
                 elapsed_s=10, censored=False, verified_finish=True, oracle_accepted=True,
                 controls_passed=True, usage_complete=True, prompt_tokens=100, completion_tokens=20,
                 cached_tokens=50)
    value.update(overrides)
    return value


class EvaluationTests(unittest.TestCase):
    def test_censored_failures_stay_in_denominator_and_never_become_latency(self):
        result = module.analyze([row("core"), row("ctf", censored=True, elapsed_s=420)])
        self.assertEqual(result["workflows"]["ctf"]["episodes"], 1)
        self.assertEqual(result["workflows"]["ctf"]["verified_successes"], 0)
        self.assertIsNone(result["pairs"][0]["latency_ratio"])
        self.assertNotIn("playbooks", result["workflows"]["ctf"])

    def test_unknown_usage_stays_unknown_despite_partial_counts(self):
        result = module.analyze([row("core"), row("ctf", usage_complete=False, prompt_tokens=None,
                                                    completion_tokens=None, known_completion_tokens=7)])
        self.assertIsNone(result["pairs"][0]["total_token_ratio"])
        self.assertFalse(result["workflows"]["ctf"]["usage_totals_exact"])
        self.assertEqual(result["workflows"]["ctf"]["known_completion_lower_bound"]["reported"], 7)
        self.assertIsNone(result["roi_gate"]["token_ratio"])
        self.assertIsNone(result["roi_gate"]["roi_warning"])

    def test_mismatched_and_missing_arms_report_pairing_errors(self):
        result = module.analyze([row("core"), row("ctf", settings_hash="different"), row("core", repeat=1)])
        self.assertEqual(len(result["pairing_errors"]), 2)
        self.assertFalse(result["pairs"])
        self.assertIsNone(result["roi_gate"]["pass_rate_delta"])
        with self.assertRaises(ValueError):
            module.analyze([row("core"), row("core")])

    def test_model_verdict_does_not_replace_oracle_and_complete_ratios_are_exact(self):
        result = module.analyze([row("core"), row("ctf", oracle_accepted=False, prompt_tokens=50, completion_tokens=10, cached_tokens=25)])
        self.assertEqual(result["workflows"]["ctf"]["verified_successes"], 0)
        self.assertEqual(result["pairs"][0]["total_token_ratio"], 0.5)
        self.assertIsNone(result["pairs"][0]["latency_ratio"])

    def test_playbook_2x2_confusion_matrix_precision_recall_and_counts(self):
        rows = [
            # TP: expected and invoked
            row("webapp", task_id="t1", playbook_expected=True, playbook_invoked=True,
                playbook_names=["waf-parser-differential"]),
            # TP #2: multiple playbooks invoked
            row("webapp", task_id="t2", playbook_expected=True, playbook_invoked=True,
                playbook_names=["self-xss-and-client-escalation", "waf-parser-differential"]),
            # FP: false trigger (not expected, but invoked)
            row("webapp", task_id="t3", playbook_expected=False, playbook_invoked=True,
                playbook_names=["waf-parser-differential"]),
            # FN: missed trigger (expected, not invoked)
            row("webapp", task_id="t4", playbook_expected=True, playbook_invoked=False,
                playbook_names=[]),
            # TN: correctly not invoked
            row("webapp", task_id="t5", playbook_expected=False, playbook_invoked=False,
                playbook_names=None),
            # Unannotated row stays out of confusion matrix counts
            row("webapp", task_id="t6", playbook_expected=None, playbook_invoked=None,
                playbook_names=None),
            # Baseline without playbook fields omits `playbooks` summary
            row("core", task_id="t1"),
        ]
        result = module.analyze(rows, baseline="core", candidate="webapp")
        self.assertNotIn("playbooks", result["workflows"]["core"])
        pb = result["workflows"]["webapp"]["playbooks"]
        self.assertEqual(pb["episodes_annotated"], 5)
        self.assertEqual(pb["episodes_invoked"], 3)
        inv = pb["invocation"]
        self.assertEqual((inv["tp"], inv["fp"], inv["fn"], inv["tn"]), (2, 1, 1, 1))
        self.assertAlmostEqual(inv["precision"], 2 / 3)
        self.assertAlmostEqual(inv["recall"], 2 / 3)
        self.assertEqual(pb["playbook_counts"], {
            "self-xss-and-client-escalation": 1,
            "waf-parser-differential": 3,
        })

    def test_playbook_field_validation_rejects_malformed_and_contradictory_rows(self):
        with self.assertRaises(ValueError):
            module.analyze([row("vr", playbook_expected="yes"), row("core")])
        with self.assertRaises(ValueError):
            module.analyze([row("vr", playbook_invoked=1), row("core")])
        with self.assertRaises(ValueError):
            module.analyze([row("vr", playbook_names="client-parser-escalation"), row("core")])
        with self.assertRaises(ValueError):
            module.analyze([row("vr", playbook_names=["   "]), row("core")])
        with self.assertRaises(ValueError):
            module.analyze([row("vr", playbook_invoked=False, playbook_names=["deterministic-sink-sweep"]), row("core")])

    def test_roi_gating_warns_when_small_gain_incurs_high_token_or_latency_cost(self):
        # 0.00 pass_rate_delta (< 0.10) with 2.5x tokens and 2.2x latency -> warns on both.
        rows = [
            row("vr-base", task_id="t1", elapsed_s=10, prompt_tokens=100, completion_tokens=20),
            row("vr-pb", task_id="t1", elapsed_s=22, prompt_tokens=250, completion_tokens=50,
                playbook_expected=True, playbook_invoked=True, playbook_names=["deterministic-sink-sweep"]),
        ]
        res = module.analyze(rows, baseline="vr-base", candidate="vr-pb")
        gate = res["roi_gate"]
        self.assertEqual(gate["paired_episodes"], 1)
        self.assertAlmostEqual(gate["pass_rate_delta"], 0.0)
        self.assertAlmostEqual(gate["token_ratio"], 2.5)
        self.assertAlmostEqual(gate["elapsed_ratio"], 2.2)
        self.assertIsNotNone(gate["roi_warning"])
        self.assertIn("token_ratio=2.50x", gate["roi_warning"])
        self.assertIn("elapsed_ratio=2.20x", gate["roi_warning"])

        # Substantial pass_rate_delta (+0.50 >= 0.10) with 2.5x tokens -> NO warning.
        rows_gain = [
            row("vr-base", task_id="t1", oracle_accepted=False, elapsed_s=10, prompt_tokens=100, completion_tokens=20),
            row("vr-pb", task_id="t1", oracle_accepted=True, elapsed_s=25, prompt_tokens=250, completion_tokens=50),
            row("vr-base", task_id="t2", oracle_accepted=True, elapsed_s=10, prompt_tokens=100, completion_tokens=20),
            row("vr-pb", task_id="t2", oracle_accepted=True, elapsed_s=25, prompt_tokens=250, completion_tokens=50),
        ]
        res_gain = module.analyze(rows_gain, baseline="vr-base", candidate="vr-pb")
        self.assertAlmostEqual(res_gain["roi_gate"]["pass_rate_delta"], 0.5)
        self.assertAlmostEqual(res_gain["roi_gate"]["token_ratio"], 2.5)
        self.assertIsNone(res_gain["roi_gate"]["roi_warning"])

        # Small pass_rate_delta (0.0) with modest cost (1.5x tokens, 1.4x latency) -> NO warning.
        rows_cheap = [
            row("vr-base", task_id="t1", elapsed_s=10, prompt_tokens=100, completion_tokens=20),
            row("vr-pb", task_id="t1", elapsed_s=14, prompt_tokens=150, completion_tokens=30),
        ]
        res_cheap = module.analyze(rows_cheap, baseline="vr-base", candidate="vr-pb")
        self.assertIsNone(res_cheap["roi_gate"]["roi_warning"])


if __name__ == "__main__":
    unittest.main()
