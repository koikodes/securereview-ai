import csv, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scoring import cwe_mapping as M
from scoring.stats import paired_difference_ci, mcnemar_exact

CSV = os.path.join(os.path.dirname(__file__), "..", "experiments", "per_sample_d469d750.csv")

class TestMapping(unittest.TestCase):
    def test_exact_and_child(self):
        self.assertTrue(M.matches_target(89, [89]))
        self.assertTrue(M.matches_target(22, [23]))      # CWE-23 is a child of CWE-22
        self.assertFalse(M.matches_target(79, [89]))

    def test_sibling_only_counts_in_related_policy(self):
        self.assertFalse(M.matches_target(327, [326], "strict"))
        self.assertTrue(M.matches_target(327, [326], "related"))

    def test_every_rule_in_data_is_mapped(self):
        rows = list(csv.DictReader(open(CSV)))
        for r in rows:
            for n in filter(None, r["snyk_rules"].split(";")):
                self.assertIn(n, M.SNYK_RULE_CWE)
            for n in filter(None, r["semgrep_rules"].split(";")):
                self.assertIn(n, M.SEMGREP_RULE_CWE)

class TestPairedCI(unittest.TestCase):
    def test_symmetric_case_contains_zero(self):
        d, lo, hi = paired_difference_ci(100, 20, 20, 10)
        self.assertAlmostEqual(d, 0.0)
        self.assertLess(lo, 0); self.assertGreater(hi, 0)

    def test_clear_difference_excludes_zero(self):
        d, lo, hi = paired_difference_ci(100, 56, 10, 106)
        self.assertGreater(lo, 0)
        self.assertAlmostEqual(d, 46 / 272, places=6)

    def test_known_value_from_run(self):
        # any-finding run d469d750: 36 vs 42 disagreements, p = 0.5716
        self.assertAlmostEqual(mcnemar_exact(36, 42), 0.5716, places=3)

if __name__ == "__main__":
    unittest.main()
