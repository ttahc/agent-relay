"""Regression for matched collaboration policies; no model or network."""
import unittest
from fair_compare import comparison

class FairComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = comparison()["cases"]

    def test_pinned_same_contract_selections(self):
        for kind, case in self.result.items():
            self.assertTrue(case["matched"], kind)
            self.assertEqual(case["git"]["grades"], case["relay"]["grades"])
            self.assertEqual(case["git"]["selections"], case["relay"]["selections"])

    def test_same_quality_different_policy(self):
        for case in self.result.values():
            for side in ("git", "relay"):
                self.assertEqual(case[side]["selections"][-1]["cost"], 14)
        self.assertEqual(self.result["single-close"]["git"]["promotions"], 1)
        self.assertEqual(self.result["rolling"]["git"]["promotions"], 3)

    def test_one_shot_and_incumbent_ties_can_differ(self):
        self.assertNotEqual(self.result["single-close"]["git"]["selections"][-1]["winner"],
                            self.result["rolling"]["git"]["selections"][-1]["winner"])

    def test_idempotent_and_conflicting_receipts(self):
        for side in ("git", "relay"):
            self.assertTrue(all(self.result["single-close"][side]["controls"].values()))

    def test_stale_acceptance_and_rescope(self):
        for side in ("git", "relay"):
            case = self.result["scoped"][side]
            self.assertEqual(case["grades"]["05-scope-change"]["status"], "FAIL")
            self.assertTrue(case["controls"]["old_parent_rejected"])
            self.assertEqual(case["selections"][-1]["winner"], "washer-retry")

    def test_stale_update_storage_specific(self):
        self.assertTrue(self.result["rolling"]["git"]["controls"]["storage_specific_old_CAS_rejected"])
        self.assertTrue(self.result["rolling"]["relay"]["controls"]["storage_specific_reselect_preserves_current"])

if __name__ == "__main__":
    unittest.main()
