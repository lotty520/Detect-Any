"""Regression checks for the offline scan timing harness."""

import io
import unittest
from contextlib import redirect_stdout

from legacy_scan_timing import over_budget, parse_measurement, summarize


class LegacyTimingTests(unittest.TestCase):
    row = ("INSTRUMENTATION_STATUS: legacyTiming=L1 idle 26,4 123"
           + " 10000,0,COMPLETE" * 5 + " 10001,1,INCOMPLETE")
    output = row + "\nOK (1 test)\n"

    def test_runner_prefix_and_plain_status(self):
        for prefix in ("", "com.detectany.app.LegacyScanTimingTest:"):
            version, init, samples = parse_measurement(prefix + self.output, "L1", "idle")
            self.assertEqual(("26,4", 123, 6), (version, init, len(samples)))
            self.assertEqual((10001, 1, "INCOMPLETE"), samples[-1])

    def test_missing_duplicate_failed_or_wrong_run(self):
        for output in ("", self.row, self.row + "\n" + self.output,
                       self.output.replace("L1", "L2"), self.output.replace("idle", "busy"),
                       self.output.replace(" 10000,0,COMPLETE", "", 1),
                       self.output.replace("26,4", "0,4"), self.output.replace("COMPLETE", "OTHER")):
            with self.assertRaises((RuntimeError, ValueError)):
                parse_measurement(output, "L1", "idle")

    def test_distribution_keeps_timeouts_and_limit_equality(self):
        rows = [(60000, 0, "COMPLETE")] * 5
        batches = [rows, rows, rows[:4] + [(60001, 1, "INCOMPLETE")]]
        buf = io.StringIO()
        with redirect_stdout(buf):
            summarize({("L1", "idle", "warm"): batches})
        self.assertEqual("L1 idle warm 15 60000 60001 60001 60001 1 1 1 0 0 0",
                         buf.getvalue().splitlines()[-1])

    def test_l1_combined_only_and_frozen_increment_cap(self):
        self.assertEqual(1, over_budget("L1", "combined", [(500_000,), (500_001,)]))
        self.assertEqual("-", over_budget("L1", "init", [(500_001,)]))
        batches = [[(t, 0, "COMPLETE")] for t in (80_000, 100_000, 120_000)]
        buf = io.StringIO()
        with redirect_stdout(buf):
            summarize({("L1", "idle", "cold"): batches})
        row = buf.getvalue().splitlines()[-1].split()
        self.assertEqual("-", row[8])
        self.assertEqual("500", row[-1])

    def test_l2_first_total_and_repeated_scan_limits(self):
        self.assertEqual(1, over_budget("L2", "combined", [(2_500_000,), (2_500_001,)]))
        self.assertEqual(1, over_budget("L2", "warm", [(1_500_000,), (1_500_001,)]))
        self.assertEqual("-", over_budget("L2", "init", [(3_000_000,)]))
        self.assertEqual("-", over_budget("L2", "cold", [(3_000_000,)]))

    def test_l2_first_scan_keeps_timeout_and_frozen_increment_cap(self):
        groups = {
            ("L2", "idle", "cold"): [[(1_700_000, 0, "COMPLETE")], [(2_000_000, 0, "LIMITED")],
                                     [(2_400_000, 1, "INCOMPLETE")]],
            ("L2", "idle", "combined"): [[(t, 0, None)] for t in (2_000_000, 2_500_000, 2_500_001)],
        }
        buf = io.StringIO()
        with redirect_stdout(buf):
            summarize(groups)
        cold, combined = [line.split() for line in buf.getvalue().splitlines()[1:]]
        self.assertEqual(["-", "1", "1", "1"], cold[8:12])
        self.assertEqual("75000", cold[-1])
        self.assertEqual(["1", "-", "-", "-"], combined[8:12])

    def test_incomplete_groups_never_get_a_summary(self):
        with redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
            summarize({("L2", "busy", "warm"): [[], [], []]})


if __name__ == "__main__":
    unittest.main()
