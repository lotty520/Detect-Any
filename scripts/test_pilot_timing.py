"""Regression checks for paired timing and resource summaries."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from pilot_timing import METRICS, compare, parse, resource_counts, run, stages


class PilotTimingTests(unittest.TestCase):
    def test_optional_resource_table_counts_only_l1_scan_pairs(self):
        def sample(serial, tier, load, enabled):
            duration = 501 if enabled == "1" and tier == "L1" else 0
            return 100, [(1000, 400, duration) + (0,) * 15] * 6

        buf = io.StringIO()
        with patch("pilot_timing.sample", sample), redirect_stdout(buf):
            run("fixture", resources=True)
        lines = buf.getvalue().splitlines()
        header = next(line.split() for line in lines if line.startswith("tier "))
        self.assertEqual(len(header), len(set(header)))
        self.assertEqual([f"{load} {phase} {n} {n} 0 0 0 0 0 0 0"
                          for load in ("busy", "idle") for phase, n in (("cold", 3), ("warm", 15))],
                         lines[-4:])

    def test_resource_counts_keep_missing_and_exact_limits_separate(self):
        def row(encode, size, objects, request):
            values = dict(encode_us=encode, allocated_B=size, objects=objects, request_B=request)
            return tuple(values.get(key, 0) for key in METRICS)
        data = [row(500, 131072, 512, 16384), row(501, 131073, 513, 16385),
                row(499, None, None, 100), row(502, -1, 514, 100)]
        self.assertEqual([2, 0, 1, 1, 2, 1, 1, 0], list(resource_counts(data)))

    def output(self, row, count=6):
        return "INSTRUMENTATION_STATUS: paired=L1 idle 0 100" + (" " + row) * count + "\nOK (1 test)"

    def test_reject_unpaired_or_partial_runs(self):
        row = "100,90,0,0,0,0,0,300,0,10,15,30,0,400,10,5,0,0"
        init, scans = parse(self.output(row), "L1", "idle", "0")
        self.assertEqual((100, 6), (init, len(scans)))
        with self.assertRaises(ValueError):
            parse(self.output(row, 5), "L1", "idle", "0")
        with self.assertRaises(ValueError):
            compare(scans, scans, warm=True)
        with self.assertRaises(ValueError):
            compare(scans[:3], scans[:2], warm=False)

    def test_missing_counters_are_not_zero_or_negative_deltas(self):
        off = [(2, -1), (3, 4), (4, 2)]
        on = [(1, 2), (2, 1), (3, 1)]
        self.assertEqual(["-1/-1/-1/-1", "NA"], list(stages(compare(off, on, False), True)))
        self.assertEqual(["3/4/4/4", "NA"], list(stages(off, False)))

    def test_pair_before_sorting(self):
        off = [(100,), (200,), (300,)]
        on = [(300,), (200,), (100,)]
        self.assertEqual(["0/200/200/200"], list(stages(compare(off, on, False), True)))

    def test_no_shadow_work_allowed_when_disabled(self):
        with self.assertRaises(ValueError):
            parse(self.output("100,90,1,0,0,0,0,300,0,10,15,30,0,400,10,5,0,0"), "L1", "idle", "0")

    def test_paired_first_total_includes_initialization_once(self):
        def sample(serial, tier, load, enabled):
            def row(duration):
                return (duration, duration) + (0,) * 16
            offset = int(enabled)
            if tier == "L1":
                return 300_000 + offset, [row(200_000)] + [row(60_000 + offset)] * 5
            return 500_000 + offset, [row(2_000_000)] + [row(1_500_000 + offset)] * 5

        buf = io.StringIO()
        with patch("pilot_timing.sample", sample), redirect_stdout(buf):
            run("fixture")
        for tier in ("L1", "L2"):
            with self.subTest(tier=tier):
                results = {tuple(line.split()[2:4]): line.split()[5] for line in buf.getvalue().splitlines()
                           if line.startswith(f"{tier} idle ")}
                for phase in ("combined", "warm"):
                    self.assertEqual("0", results[phase, "off"])
                    self.assertEqual("3" if phase == "combined" else "15", results[phase, "on"])
                    self.assertEqual("-", results[phase, "delta"])
                self.assertEqual("-", results["cold", "on"])


if __name__ == "__main__":
    unittest.main()
