import tempfile
import unittest
from pathlib import Path

from l2_risk_audit import GROUPS, audit_groups, history, report, summarize


class HistoryTest(unittest.TestCase):
    def test_complete_and_interrupted_do_not_mix(self):
        data = report()
        for tier, index in (("L1", 2), ("L2", 3)):
            groups = data["complete"][tier]
            self.assertEqual([10, 100, 10, 100], [s["attempts"] for s in groups.values()])
            for s in groups.values():
                self.assertEqual(s["callbacks"], s["outcomes"][index])
                self.assertIsNone(s["attributed"])
        self.assertEqual(dict(processes=1, upperBound=11, attempts=None, delivered=None),
                         data["interruptedL2"])

    def test_fail_closed_without_echo(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "d5-redmi-L1.json").write_text("DO_NOT_PRINT")
            with self.assertRaisesRegex(ValueError, "^Invalid audit counts or lineage$"):
                history("L1", Path(root))

    def test_missing_duplicate_and_bad_totals(self):
        groups = [(name, [{"us": 1, "serverUs": 1}] * n, [0, 0, 0, n])
                  for name, n in zip(GROUPS, (10, 100, 10, 100))]
        for bad in (groups[:-1], groups + groups[:1],
                    [(GROUPS[0], [{"failure": 1}] * 10, [0, 0, 1, 0])] + groups[1:]):
            with self.assertRaises(ValueError):
                audit_groups(bad)

    def test_empty_and_timeout(self):
        self.assertIsNone(summarize(0, 0, [0]*4, 0)["failures"])
        empty = summarize(1, 1, [0]*4, 0)
        self.assertEqual([None]*4, empty["outcomes"])
        self.assertIsNone(empty["attributed"])
        both = summarize(2, 2, [0, 0, 0, 1], 1)
        self.assertEqual(("2/2", "1/2", "1/1"),
                         (both["failures"], both["callbacks"], both["attributed"]))

    def test_invalid_counts(self):
        for counts in ([0]*3, [0]*4, [True, 0, 0, 0], [-1, 2, 0, 0], [1]*4):
            with self.assertRaises(ValueError):
                summarize(1, 0, counts, 0)
        with self.assertRaises(ValueError):
            summarize(1, 1, [0]*4, 1)
