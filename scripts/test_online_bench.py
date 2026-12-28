import io
import unittest
from contextlib import redirect_stdout
from online_bench import parse_batch, finish, ranks, group_rows, report
from verify_online_device import local_counts, verify
from pathlib import Path


class BenchmarkTest(unittest.TestCase):
    line = "RC3 L1 coverage=2,2,0,0,0 us=1,2,3,4,5,15,1\n"
    server = b"0011 800 6000 20 30 40 50 60 70\n"
    counts = b"[0,0,10,0]\n[0,0,100,0]\n" * 2

    def test_groups_partition_all_attempts_and_use_nearest_rank(self):
        groups = [group_rows(list(range(220)), n) for n in range(4)]
        self.assertEqual([10, 100, 10, 100], list(map(len, groups)))
        self.assertEqual(list(range(220)), sorted(sum(groups, [])))
        self.assertEqual(list(range(0, 220, 22)), groups[0])
        self.assertEqual(list(range(11, 220, 22)), groups[2])
        self.assertEqual([5, 10, 10, 10], ranks(range(10, 0, -1)))
        self.assertEqual([50, 95, 99, 100], ranks(range(1, 101)))
        self.assertRaises(ValueError, group_rows, list(range(219)), 1)

    def test_only_explicit_modes_and_complete_batches(self):
        self.assertRaises(ValueError, verify, "", Path("shark"), benchmark=True)
        for output in (self.line * 10, self.line * 12, self.line.replace("L1", "L2") + self.line * 10):
            self.assertRaises(RuntimeError, parse_batch, output, "L1", local_counts)

    def test_missing_and_duplicate_callbacks_fail_closed(self):
        rows = parse_batch(self.line * 11, "L1", local_counts)
        for body in (self.server * 219, self.server * 221, self.server.replace(b"0011", b"1111") * 220,
                     self.server.replace(b"800", b"16385") * 220, b"-\n" * 220):
            self.assertRaises(RuntimeError, finish, rows * 20, body + self.counts, "L1")
        self.assertRaises(RuntimeError, finish, rows * 20, self.server * 220 +
                          self.counts.replace(b"100", b"101"), "L1")

    def test_failed_attempt_keeps_its_position(self):
        rows = parse_batch("RC3 L1 failure=TIMEOUT\n" + self.line * 10, "L1", local_counts)
        for _ in range(19):
            rows.extend(parse_batch(self.line * 11, "L1", local_counts))
        result = finish(rows, b"-\n" + self.server * 219 + self.counts.replace(b"10,", b"9,", 1), "L1")
        self.assertEqual(result["rows"][0], {"failure": "TIMEOUT"})
        self.assertEqual(result["rows"][1]["serverUs"], [6000,20,30,40,50,60,70])

    def test_report_preserves_totals_and_uses_english(self):
        rows = [parse_batch(self.line * 11, "L1", local_counts) for _ in range(20)]
        data = finish(sum(rows, []), self.server * 220 + self.counts, "L1")
        data["harness"] = "test"
        with redirect_stdout(io.StringIO()) as output:
            report(data, "L1")
        text = output.getvalue()
        self.assertEqual(text.count("### "), 4)
        self.assertEqual(text.count("Local time exceeded 500 ms in 0/10 calls."), 2)
        self.assertEqual(text.count("Local time exceeded 60 ms in 0/100 calls."), 2)
        self.assertEqual(text.count("| End to end | 0.015 / 0.015 / 0.015 / 0.015 |"), 4)
