"""Regression tests for the scripted three-mode comparison. No model/network."""
import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

import compare

ROOT = Path(__file__).resolve().parent


def without_timing(result):
    """Return a deep copy with measured wall time removed for reproducibility checks."""
    result = copy.deepcopy(result)
    for method in result["methods"].values():
        method.pop("elapsed_ms", None)
    if "simulated_quicklook" in result:
        result["simulated_quicklook"].pop("elapsed_ms", None)
    return result


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = compare.run_comparison()

    def test_all_methods_share_contract_and_artifacts(self):
        expected = sorted(fixture for _, fixture, _ in compare.ARTIFACTS)
        self.assertEqual(self.result["artifact_files"], expected)
        self.assertEqual(len(self.result["contract_sha"]), 64)
        for name, method in self.result["methods"].items():
            self.assertEqual(method["artifacts_used"], expected, name)

    def test_all_methods_reach_same_verified_quality(self):
        for name, method in self.result["methods"].items():
            final = method["final"]
            self.assertEqual(final["status"], "PASS", name)
            self.assertEqual(final["cost"], 14, name)
            self.assertEqual(method["erroneous_acceptances"], 0, name)

    def test_manual_git_needs_per_delivery_reviews(self):
        manual = self.result["methods"]["git-manual"]
        self.assertEqual(manual["manual_intervention_breakdown"]["delivery_reviews"], 6)
        self.assertEqual(manual["manual_interventions"], 7)
        self.assertEqual(manual["step_count"], 20)
        for other in ("independent-contest", "scoped-challenge"):
            self.assertEqual(self.result["methods"][other]["manual_interventions"], 1)
        self.assertEqual(manual["accepted_history"],
                         [{"id": "01-baseline", "cost": 37, "trusted": "PASS"},
                          {"id": "04-challenge", "cost": 22, "trusted": "PASS"},
                          {"id": "05-scope-change", "cost": 14, "trusted": "PASS"}])
        self.assertCountEqual(manual["rejected_deliveries"],
                              ["02-missing", "03-regression", "06-stale-candidate"])

    def test_independent_contest_selects_cheapest_complete_artifact(self):
        independent = self.result["methods"]["independent-contest"]
        self.assertEqual(independent["final"]["id"], "05-scope-change")
        self.assertEqual(independent["evaluations"]["05-scope-change"]["status"], "PASS")
        self.assertEqual(independent["evaluations"]["02-missing"]["status"], "FAIL")
        self.assertEqual(independent["evaluations"]["03-regression"]["status"], "FAIL")
        self.assertCountEqual(independent["rejected_deliveries"],
                              ["02-missing", "03-regression"])
        self.assertCountEqual(independent["valid_not_selected"],
                              ["01-baseline", "04-challenge", "06-stale-candidate"])

    def test_scoped_challenge_rejects_scope_violation_and_stale_baseline(self):
        scoped = self.result["methods"]["scoped-challenge"]
        violation = scoped["evaluations"]["05-scope-change"]
        self.assertEqual(violation["status"], "FAIL")
        self.assertIn("out-of-scope modification", violation["findings"])
        # Same bytes were valid as an independent candidate in the contest above.
        self.assertEqual(
            self.result["methods"]["independent-contest"]["evaluations"]["05-scope-change"]["status"],
            "PASS")
        stale = scoped["evaluations"]["06-stale-candidate"]
        self.assertEqual(stale["status"], "PASS")
        self.assertIn("06-stale-candidate", scoped["superseded"])
        self.assertIn("06-stale-candidate", scoped["rejected_deliveries"])
        self.assertEqual(scoped["final"]["id"], "05-washer-challenge")
        self.assertEqual(scoped["rework_rounds"], 1)
        self.assertEqual(scoped["accepted_history"],
                         [{"id": "01-baseline", "cost": 37, "trusted": "PASS"},
                          {"id": "04-challenge", "cost": 22, "trusted": "PASS"},
                          {"id": "05-washer-challenge", "cost": 14, "trusted": "PASS"}])

    def test_simulated_quicklook_shows_error_but_is_labelled_simulated(self):
        quicklook = self.result["simulated_quicklook"]
        self.assertTrue(quicklook["simulated"])
        self.assertEqual(quicklook["reviewer"], "simulated-quicklook")
        self.assertEqual(quicklook["erroneous_acceptances"], 1)
        self.assertEqual(quicklook["rework_rounds"], 1)
        self.assertEqual(quicklook["evaluations"]["03-regression"]["review_accepted"], True)
        self.assertEqual(quicklook["evaluations"]["03-regression"]["trusted_status"], "FAIL")
        self.assertEqual(quicklook["final"]["cost"], 37)

    def test_counts_and_timing_are_present(self):
        for method in self.result["methods"].values():
            self.assertGreater(method["step_count"], 0)
            self.assertGreater(method["command_count"], 0)
            self.assertGreaterEqual(method["elapsed_ms"], 0)
        self.assertIn("measured", self.result["measured_vs_simulated"])
        self.assertIn("simulated_or_assumed", self.result["measured_vs_simulated"])

    def test_cli_output_reproduces_metrics_ignoring_wall_time(self):
        proc = subprocess.run([sys.executable, "-B", str(ROOT / "compare.py")],
                              capture_output=True, text=True, timeout=60, cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        fresh = json.loads(proc.stdout)
        self.assertEqual(without_timing(fresh), without_timing(self.result))


if __name__ == "__main__":
    unittest.main(verbosity=2)
