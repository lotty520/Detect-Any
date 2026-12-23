import copy
import unittest

from mirror_replay import classify, intervals, replay_order, summarize, validate, window


def trace(mode="readonly"):
    s = dict(id="a"*16, model="Fixture", api=36, version="5.0.1", apk="a"*64, tests="b"*64,
             mode=mode, status="complete", clocks=[[0, 0], [0, 0]], start=3000, stop=10500,
             fps=[[t, 11] for t in range(4000, 9001, 1000)], samples=[])
    for i in range(1, 15):
        t = i*1000-500
        s["samples"].append(dict(n=i, t=t, end=t+20, watch="OK", counts=[0]*6,
                                  recording="NOT_VISIBLE", endpoint="UNAVAILABLE", pointer="INSUFFICIENT",
                                  route="DEFAULT", location="DEFAULT", display="COMPLETE", displays=0,
                                  input="NONE", keys=0, downs=0, events=0, mp="idle", risks=[0]*4, score=0))
    return s


def report(s, operated=False):
    return next(summarize([s, copy.deepcopy(s)], [s["id"]], [s["id"]] if operated else []))


class SessionTest(unittest.TestCase):
    def test_keyboard_delivery_is_not_pointer_attribution(self):
        s = trace("keyboard_sdk")
        self.assertEqual(classify(s, True, True)["operation"], "not_delivered")
        for row in s["samples"][6:]:
            row["keys"] = 2
        self.assertEqual(report(s)["operation"]["V"], 0)
        r = report(s, True)
        self.assertEqual(r["operation"]["O/V"], "0/1")
        self.assertEqual(r["operation"]["H/O"], "unverified")
        self.assertEqual(r["pointerControl"]["F/N"], "0/1")
        s["samples"][6]["pointer"] = "CANDIDATE"
        r = report(s, True)
        self.assertEqual(r["operation"]["H/V"], "0/1")
        self.assertEqual(r["pointerControl"]["F/N"], "1/1")
        s["samples"][6]["pointer"] = "UNKNOWN"
        self.assertEqual(report(s, True)["pointerControl"]["F/N"], "unverified")

    def test_keyboard_mixed_or_outside_aligned_window(self):
        s = trace("keyboard_sdk")
        for row in s["samples"][10:]:
            row["keys"] = 1
        self.assertEqual(classify(s, True, True)["operation"], "not_delivered")
        for row in s["samples"][6:]:
            row.update(keys=2, downs=1)
        r = report(s, True)
        self.assertEqual(r["inputStates"]["mixed_input"], 1)
        self.assertEqual((r["operation"]["V"], r["pointerControl"]["N"]), (0, 0))
        self.assertEqual(r["channels"]["recording"]["V"], 1)

    def test_duplicate_and_zero_denominator(self):
        s = trace()
        r = report(s)
        self.assertEqual(r["attempts"], 1)
        self.assertEqual(r["channels"]["recording"]["H/V"], "0/1")
        self.assertEqual(r["operation"]["F/N"], "0/1")
        self.assertEqual(r["operation"]["H/O"], "unverified")
        with self.assertRaises(ValueError):
            list(summarize([s, dict(s, mode="sdk")]))

    def test_commands_are_not_operations(self):
        s = trace("sdk")
        self.assertEqual(classify(s, True, True)["operation"], "not_delivered")
        self.assertEqual(report(s, True)["operation"]["V"], 0)
        for r in s["samples"][6:]:
            r.update(downs=2, pointer="NONE")
        self.assertEqual(report(s)["operation"]["V"], 0)
        self.assertEqual(report(s, True)["operation"]["H/V"], "0/1")
        self.assertEqual(report(s, True)["operation"]["O"], 0)

    def test_device_present_vs_delivery(self):
        s = trace("present")
        for r in s["samples"][3:10]:
            r.update(input="PRESENT")
        self.assertTrue(classify(s, True)["presence"])
        self.assertEqual(report(s)["operation"]["F/N"], "0/1")
        s["mode"] = "uhid"
        for r in s["samples"][6:]:
            r["downs"] = 1
        for r in s["samples"][6:10]:
            r["pointer"] = "CANDIDATE"
        self.assertEqual(report(s, True)["operation"]["H/O"], "1/1")
        self.assertTrue(classify(s, True, True)["removed"])

    def test_missing_device_or_lost_focus_not_a_clean_control(self):
        s = trace("present")
        self.assertFalse(classify(s, True)["controlValid"])
        self.assertEqual(report(s)["operation"]["N"], 0)
        s["samples"][5]["watch"] = "INTERRUPTED"
        self.assertIsNone(window(s))

    def test_connect_only_cannot_prove_ongoing_mirror(self):
        s = trace()
        for row in s["samples"][3:]:
            row["counts"][3] = 1
        for row in s["samples"][10:]:
            row["counts"][4] = 1
        r = report(s)
        self.assertEqual(r["transitions"]["connect"]["other_add"]["H/V"], "1/1")
        self.assertEqual(r["channels"]["other_add"]["H/V"], "0/1")
        self.assertEqual(r["transitions"]["disconnect"]["other_remove"]["H/V"], "1/1")

    def test_limits_keep_video_denominator(self):
        s = trace()
        for r in s["samples"]:
            r.update(watch="TRUNCATED", recording="UNSUPPORTED")
        for k in ("default_change", "recording"):
            c = report(s)["channels"][k]
            self.assertEqual((c["O/V"], c["limited"], c["H/O"]), ("0/1", 1, "unverified"))
        self.assertEqual(report(s)["channels"]["secondary"]["O"], 1)

    def test_phase_deltas_and_legal_control(self):
        s = trace("dynamic")
        for i, row in enumerate(s["samples"]):
            row["counts"][2] = int(i >= 3) + int(i >= 6) + int(i >= 10)
        result = classify(s, True)
        self.assertEqual([result[k][2] for k in ("connect", "steady", "disconnect")], [1, 1, 1])
        self.assertEqual(report(s)["channels"]["default_change"]["F/N"], "1/1")

    def test_incomplete_and_private_data(self):
        s = trace()
        for state in ("cancelled", "focus", "timeout", "failed", "cleanup"):
            self.assertNotIn("video", classify(dict(s, status=state), True))
        self.assertEqual(classify(s)["state"], "unverified")
        self.assertEqual(classify(dict(s, fps=[]), True)["state"], "no_video")
        self.assertEqual(report(dict(s, samples=[]))["channels"]["recording"]["O/V"], "0/1")
        for key, value in [("raw", "data"), ("counts", [129]*6), ("location", "PrivateMarker")]:
            with self.assertRaises(ValueError):
                t = trace()
                t["samples"][1][key] = value
                validate(t)


class OrderTest(unittest.TestCase):
    def fixture(self, cold):
        s = trace()
        s.update(start=0 if cold else 3000, stop=20500,
                 fps=[[t, 10] for t in range(1000 if cold else 4000, 20001, 1000)])
        base = s["samples"][0]
        s["samples"] = []
        for i in range(48):
            t = i*500 + (4000 if cold else 500)
            n = i+1 if cold or i < 19 else i-18
            row = dict(base, n=n, t=t, end=t+20, counts=[0]*6)
            row["counts"][3] = int(not cold and 6 <= i < 19)
            row["counts"][4] = int(t >= 20500)
            s["samples"].append(row)
        return dict(order="cold" if cold else "recreate", launch=3000 if cold else 0,
                    split=None if cold else 19, trace=s)

    def test_cold_start_does_not_invent_an_add_or_count_starter_frames(self):
        r = self.fixture(True)
        ids = [r["trace"]["id"]]
        self.assertEqual(replay_order(r, [])["state"], "unverified")
        segment, = replay_order(r, ids)["segments"]
        self.assertEqual(segment["total"], [0, 0, 0, 0, 1, 0])
        for launch in (0, 4100):
            self.assertEqual(replay_order(dict(r, launch=launch), ids)["state"], "unaligned")
        r["trace"]["fps"] = r["trace"]["fps"][:8]
        self.assertEqual(replay_order(r, ids)["state"], "unaligned")

    def test_recreated_starts_from_zero_without_subtracting_the_old_generation(self):
        r = self.fixture(False)
        ids = [r["trace"]["id"]]
        before, after = replay_order(r, ids)["segments"]
        self.assertEqual(before["total"][3:], [1, 0, 0])
        self.assertEqual(after["initial"], [0]*6)
        self.assertEqual(after["total"][3:], [0, 1, 0])
        self.assertIsNone(window(r["trace"]))
        with self.assertRaises(ValueError):
            replay_order(dict(r, split=20), ids)
        r["trace"]["samples"][18]["counts"][3] = 0
        with self.assertRaises(ValueError):
            replay_order(r, ids)

    def test_registration_gaps_and_truncation_are_not_valid_absences(self):
        for cold in (True, False):
            r = self.fixture(cold)
            ids = [r["trace"]["id"]]
            r["trace"]["samples"][23]["watch"] = "INTERRUPTED"
            self.assertEqual(replay_order(r, ids)["state"], "unaligned")
            r = self.fixture(cold)
            r["trace"]["fps"][7][1] = 0
            self.assertEqual(replay_order(r, ids)["state"], "unaligned")


class WindowTest(unittest.TestCase):
    def test_rate_and_duration(self):
        for end in (4999, 5000, 5001):
            self.assertEqual(bool(intervals([[0,1],[1500,1],[3100,1],[end,1]])), end >= 5000)
        for gap in (1999, 2000, 2001):
            self.assertEqual(bool(intervals([[0,1],[gap,1],[3500,1],[5100,1]])), gap <= 2000)

    def test_buffering_zero_and_order(self):
        s = trace()
        for ticks in ([[20930, 10]]*11, [[0,1],[1,1],[1200,1]], list(reversed(s["fps"]))):
            self.assertFalse(intervals(ticks))
        s["fps"][2][1] = 0
        self.assertEqual(classify(s, True)["state"], "unaligned")

    def test_stable_boundaries(self):
        s = trace()
        self.assertEqual(len(window(s)[1]), 5)
        self.assertIsNone(window(dict(s, start=2510)))
        self.assertIsNone(window(dict(s, stop=11500)))
        self.assertIsNone(window(dict(s, samples=s["samples"][:-1])))
        s["samples"][1]["route"] = "REMOTE"
        self.assertIsNone(window(s))

    def test_skew_uncertainty_and_order(self):
        s = trace()
        self.assertIsNone(window(dict(s, clocks=[[0, 10], [11, 20]])))
        self.assertIsNone(window(dict(s, clocks=[[-501, 0], [-10, 10]])))
        self.assertEqual(len(window(dict(s, clocks=[[-10, 0], [-2, 10]]))[1]), 5)
        s["samples"][6]["t"] -= 1000
        self.assertIsNone(window(s))
