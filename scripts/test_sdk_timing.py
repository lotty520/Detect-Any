"""Check the independent SDK benchmark with synthetic, nonidentifying counters."""
from contextlib import redirect_stdout
from io import StringIO
import unittest
from sdk_timing import attempts, candidate_lines, compare, grouped, parse, report, schedule, stats, summarize


def fixture(version="A", model="Pixel 8"):
    groups = {}
    for tier, load, index in schedule(version):
        count = 4 if tier == "L1" else 13
        calls = []
        for i in range(11):
            us = 60_000 if i else 400_000
            calls.append(["OK", us, us if i else us + 100_000, 2, count, count, 90, 100, -1, ".".join(["1"] * count)])
        groups[f"{tier}/{load}/{index}"] = dict(init=100_000, valid=True, state="OK", calls=calls)
    return dict(model=model, version=version, hashes=[version, "test"], groups=groups)


class SdkTimingTest(unittest.TestCase):
    def test_temporary_limits_are_inclusive_and_keep_original_comparison(self):
        records = [fixture("L1-temp", model) for model in ("Pixel 8", "23124RN87C")]
        for record in records:
            for group in record["groups"].values():
                for i, row in enumerate(group["calls"]):
                    row[1:3] = [70_000, 70_000] if i else [150_000, 250_000]
                    row[-1] = "1.2.2.1"
        calls = records[1]["groups"]["L1/idle/0"]["calls"]
        for row in calls[1:6]:
            row[1:3] = [80_000, 80_000]
        output = StringIO()
        with redirect_stdout(output):
            self.assertTrue(report(records))
            self.assertIn("warm 70000 50000 False", output.getvalue())
            self.assertIn("warm 70000 70000 80000 80000 0 True", output.getvalue())
            for index, column, value in ((0, 2, 250_001), (1, 2, 80_001), (6, 2, 70_001),
                                         (1, 0, "TIMEOUT"), (1, -1, "1.2.6.1"), (1, 6, 16385)):
                with self.subTest(index=index, column=column, value=value):
                    old = calls[index][column]
                    calls[index][column] = value
                    self.assertFalse(report(records))
                    calls[index][column] = old
            self.assertRaises(ValueError, report, records + [fixture()])
            self.assertRaises(ValueError, report, records[:1])
            calls.pop()
            self.assertRaises(ValueError, report, records)

    def test_m5_cannot_mix_with_the_previous_experiment(self):
        a, b = fixture("M5-base"), fixture("M5-final")
        self.assertEqual(220, attempts(a)["planned"])
        self.assertEqual(4, len(list(compare(a, b))))
        self.assertEqual(list(candidate_lines(fixture("M4-final"))), list(candidate_lines(b)))
        self.assertRaises(ValueError, list, compare(fixture("M4-final"), a))
        self.assertRaises(ValueError, report, [a, b, fixture("M4-final")])
        self.assertRaises(ValueError, report, [b, fixture("M5-final", "23124RN87C")])

    def test_m4_is_separate_and_uses_inclusive_total_time(self):
        a, b = fixture("M4-base"), fixture("M4-final")
        self.assertEqual(220, attempts(a)["planned"])
        self.assertEqual(4, len(list(compare(a, b))))
        self.assertRaises(ValueError, list, compare(fixture(), a))
        self.assertRaises(ValueError, report, [a, fixture("M4-base", "23124RN87C")])
        for group in b["groups"].values():
            group["init"] = 60_000
            for n, row in enumerate(group["calls"]):
                row[1:3] = [50_000, 50_000] if n else [40_000, 100_000]
        busy = b["groups"]["L1/busy/0"]["calls"]
        busy[0][2] += 1
        for row in busy[1:7]:
            row[1:3] = [50_001, 50_001]
        self.assertEqual([
            ("L1", "busy", "cold", 100_001, 100_000, False),
            ("L1", "busy", "warm", 50_001, 50_000, False),
            ("L1", "idle", "cold", 100_000, 100_000, True),
            ("L1", "idle", "warm", 50_000, 50_000, True),
        ], list(candidate_lines(b)))

    def test_limits_and_attempts(self):
        a = fixture()
        calls = a["groups"]["L1/idle/0"]["calls"]
        calls[0][2] += 1
        calls[1][2] += 1
        calls[2][0] = "TIMEOUT"
        results = {r[:3]: r[3:8] for r in summarize(a)}
        self.assertEqual((10, 0, 0, 1, 0), results["L1", "idle", "cold"])
        self.assertEqual((100, 1, 1, 1, 0), results["L1", "idle", "warm"])
        self.assertEqual(440, sum(x[0] for x in results.values()))

    def test_reject_missing_samples_or_early_worker_end(self):
        a = fixture()
        first = a["groups"]["L1/idle/0"]
        first["valid"] = False
        self.assertRaises(ValueError, grouped, a)
        first["valid"] = True
        first["calls"].pop()
        self.assertRaises(ValueError, grouped, a)
        a["groups"].pop("L1/idle/0")
        self.assertRaises(ValueError, grouped, a)

    def test_pair_before_sort_and_missing_metrics(self):
        a, b = fixture(), fixture("B")
        for record, index in ((a, 1), (b, 2)):
            record["groups"][f"L1/idle/{index}"]["calls"][0][2] += 200
        rows = list(compare(a, b))
        self.assertEqual(4, len(rows))
        self.assertEqual("0/200/200/200", rows[2][5])
        self.assertEqual("NA", rows[2][-1])
        self.assertEqual("50/95/99/100", stats(list(range(1, 101))))

    def test_incomplete_rounds_keep_terminal_counts_without_pairing(self):
        a = fixture()
        a["groups"]["L1/idle/0"].update(calls=[], state="REJECTED")
        a["groups"]["L1/busy/0"]["calls"][2][0] = "TIMEOUT"
        self.assertEqual(dict(planned=440, observed=429, missing=11, failed=1,
                              init_failures=1, invalid_load=0, states={"OK": 428, "TIMEOUT": 1}), attempts(a))
        self.assertRaises(ValueError, grouped, a)

    def test_reject_incomparable_versions(self):
        a = fixture()
        self.assertRaises(ValueError, list, compare(a, fixture()))
        self.assertRaises(ValueError, list, compare(a, fixture("C", "23124RN87C")))
        changed = fixture("C")
        changed["hashes"][1] = "other"
        self.assertRaises(ValueError, list, compare(a, changed))
        self.assertRaises(ValueError, report, [a])
        self.assertRaises(ValueError, report, [a, a])
        b = fixture(model="23124RN87C")
        b["hashes"][1] = "other"
        self.assertRaises(ValueError, report, [a, b])

    def test_parse_failures_duplicates_and_coverage(self):
        head = "INSTRUMENTATION_STATUS: sdkPerf=L1 idle 1 true 100 OK "
        ok = "0,OK,20,120,11,4,4,88,100,-1,1.1.2.1"
        failure = "1,CANCELLED,20,20,-1,-1,-1,-1,-1,-1,-"
        def extract(line):
            return parse(head + line + "\nOK (1 test)", "L1", "idle", 1)
        self.assertEqual("CANCELLED", extract(ok + " " + failure)["calls"][1][0])
        for invalid in (ok + " " + ok, ok.replace("1.1.2.1", "1.1.2.3"), ok.replace("120", "119")):
            self.assertRaises(ValueError, extract, invalid)


if __name__ == "__main__":
    unittest.main()
