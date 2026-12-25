import contextlib
import io
from pathlib import Path
import tempfile
import unittest

import slm_matrix as slm


class SystemlessMatrixTest(unittest.TestCase):
    def setUp(self):
        self.rows = slm.read(Path(__file__).parent / "fixtures/slm-review.json")
        self.hit = dict(self.rows[1], origin="device", launch="ordinary", cert="both")
        self.miss = dict(self.hit, scan=6, session=6, role="unchanged",
                         receipt="SLM1 L2 26 4 1 unchecked true O2 MISS ABSENT OTHER false false NONE")

    def controls(self):
        return [self.hit, self.miss] + [
            dict(self.miss, role=name, device=i, vendor=i, host="clean")
            if name == "clean" else dict(self.miss, role=name, device=i)
            for i, name in enumerate(("near", "debug", "stock", "clean", "clean"), 3)
        ]

    def test_counts_and_idempotence(self):
        data = slm.assess(self.rows)
        self.assertEqual(data, slm.assess(self.rows[::-1] + self.rows))
        self.assertEqual((4, 4), (data["main_scans"], data["targets"]))
        group, = data["groups"]
        self.assertEqual([3, 4], group["positive"]["hits"])
        for name in ("overlap", "added", "without_original", "unknown"):
            self.assertEqual([1, 4], group["positive"][name])
        self.assertIsNone(group["ordinary"]["added"])
        self.assertFalse(data["decisions"])

    def test_missing_and_retry_never_rewrite_primary(self):
        main = dict(self.hit, report="missing", receipt=None)
        repeat = dict(self.hit, scan=50, attempt="repeat1")
        group, = slm.assess([repeat, main])["groups"]
        self.assertEqual([0, 1], group["valid"])
        self.assertEqual(1, group["missing"])
        self.assertIsNone(group["positive"]["hits"])
        group, = slm.assess([repeat, dict(main, report="invalid")])["groups"]
        self.assertEqual(1, group["invalid"])
        self.assertIsNone(group["ordinary"]["added"])
        for change in [dict(device=True), dict(scan=8), dict(backend="directory"), dict(session=5),
                       dict(receipt=self.miss["receipt"]), dict(launch="outside")]:
            with self.assertRaises(slm.InputError):
                slm.assess([self.hit, dict(self.hit, **change)])

    def test_mixed_environment_and_cross_target(self):
        second = dict(self.hit, target="O1", receipt=self.hit["receipt"].replace("O2", "O1"))
        self.assertEqual(1, slm.assess([self.hit, second])["main_scans"])
        for field, val in dict(family=9, system=2, kernel=4, ota=2, os="custom", variant="debug",
                               build=2, grant="yes", launch="instrumented").items():
            with self.assertRaises(slm.InputError):
                slm.assess([self.hit, dict(second, **{field: val})])
            rows = self.controls()
            rows[1] = dict(self.miss, **{field: val})
            self.assertTrue(all(d["observation"] == "pending" for d in slm.assess(rows)["decisions"]))

    def test_no_unverified_increment(self):
        for change in [dict(launch=s) for s in ("instrumented", "export", "replay", "unknown")] + [
            dict(grant="yes"), dict(identity="unknown"), dict(origin="history"), dict(pair="mismatch"),
            dict(reference="expired"), dict(provider="unknown"), dict(host="apatch"), dict(baseline="unknown")]:
            group, = slm.assess([dict(self.hit, **change)])["groups"]
            self.assertIsNone(group["ordinary"]["added"])
        unknown = dict(self.miss, receipt=self.rows[-1]["receipt"])
        group, = slm.assess([unknown])["groups"]
        self.assertIsNone(group["negative"]["false_positive"])
        self.assertEqual(1, group["unknown"])

    def test_scoped_decision_and_shared_failure(self):
        def result(rows):
            return slm.assess(rows)["decisions"][0]
        rows = self.controls()
        self.assertEqual("pass", result(rows)["increment"])
        # SLM2 now has its own schema. Relabelling a legacy receipt is invalid.
        with self.assertRaises(slm.InputError):
            result([dict(r, revision=2) for r in rows])
        for field, value in (("launch", "instrumented"), ("cert", "missing")):
            self.assertEqual("pending", result([dict(r, **{field: value}) for r in rows])["observation"])
        self.assertEqual("pending", result(rows[:-1])["observation"])
        self.assertEqual("pass", result([dict(r, grant="yes") for r in rows])["observation"])
        self.assertEqual("pending", result([dict(r, grant="yes") for r in rows])["increment"])
        bad = dict(self.hit, role="near", device=23, vendor=23)
        self.assertEqual("reject", result([bad, self.hit])["observation"])
        for reason in ("loss", "attribution", "upgrade", "duplicate"):
            self.assertEqual("reject", result([dict(self.hit, error=reason)])["observation"])
        other = dict(self.miss, error="isolation", device=8, target="F1", template="directory",
                     receipt=self.miss["receipt"].replace("O2", "F1"))
        self.assertEqual(["reject", "reject"], [d["increment"] for d in slm.assess(rows + [other])["decisions"]])

    def test_file_requires_rebind_and_cannot_add_a_reference(self):
        def file(row, role, i, observation):
            return dict(row, role=role, backend="directory", template="directory", target="F1",
                        session=i, scan=i, receipt="SLM1 L2 26 4 1 unchecked true F1 " + observation)
        rows = [file(self.hit, "positive", 1, "HIT STRUCTURE DIRECTORY false false NONE")]
        for i, role in enumerate(["unchanged", "apex", "directory", "clean", "clean"], 2):
            item = file(self.miss, role, i, "MISS ABSENT OTHER false false NONE")
            if role == "clean":
                item.update(device=i, vendor=i, host="clean")
            rows.append(item)
        rebind = file(self.miss, "rebind", 8, "MISS ORIGINAL OTHER false false NONE")
        unknown = file(self.miss, "rebind", 8, "UNKNOWN FILE_UNKNOWN OTHER false false NONE")
        self.assertEqual("pending", slm.assess(rows + [unknown])["decisions"][0]["observation"])
        result = slm.assess(rows + [rebind])["decisions"][0]
        self.assertEqual(("pass", "pending"), (result["observation"], result["increment"]))
        with self.assertRaises(slm.InputError):
            slm.assess([file(self.hit, "positive", 9, "HIT STRUCTURE DIRECTORY true false NEW")])

    def test_relative_and_absolute_do_not_share_controls(self):
        relative = dict(self.hit, template="relative", device=10, receipt=self.hit["receipt"].replace(
            "ABSOLUTE", "RELATIVE"))
        results = slm.assess(self.controls() + [relative])["decisions"]
        self.assertEqual({"absolute": "pass", "relative": "pending"},
                         {r["scope"][-1]: r["observation"] for r in results})

    def test_strict_redaction(self):
        for change in [dict(token="private"), dict(receipt="/data/private"), dict(device="private"),
                       dict(receipt=self.hit["receipt"].replace("NEW", "private")),
                       dict(receipt=self.hit["receipt"].replace("true false NEW", "false false NEW"))]:
            with self.assertRaises(slm.InputError):
                slm.assess([dict(self.hit, **change)])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "private"
            path.write_text('{"slm1": [], "slm1": ["private"]}', encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stderr(out):
                self.assertEqual(3, slm.main([path]))
            self.assertNotIn("private", out.getvalue())


class OverlayMatrixTest(unittest.TestCase):
    def setUp(self):
        self.rows = slm.read(Path(__file__).parent / "fixtures/slm-review-r2.json")
        self.hit = dict(self.rows[0], origin="device", launch="ordinary", cert="both")
        self.absent = dict(self.hit, scan=7, session=7, role="unchanged",
                           receipt="SLM2 L2 26 4 1 unchecked true O2 MISS ABSENT OTHER "
                                   "false false NONE UNKNOWN UNKNOWN UNKNOWN UNKNOWN NONE")

    def test_inline_marker_and_repeated_keys(self):
        o1 = self.absent["receipt"].replace("O2", "O1")
        o2 = self.hit["receipt"]
        output = ".INSTRUMENTATION_STATUS: slm=" + o2 + "\nslm=" + o1
        self.assertEqual({"O1": o1, "O2": o2}, slm.extract_receipts(output, 2))
        for bad in [output + "\nslm=" + o2, output + "/secret", output.replace("SLM2", "SLM1"),
                    output.replace("L2", "L3", 1), output.replace("O2", "F1")]:
            with self.assertRaises(slm.InputError) as error:
                slm.extract_receipts(bad, 2)
            self.assertNotIn("secret", str(error.exception))
        other = dict(self.hit, scan=9, session=9)
        result = slm.assess([other, self.hit, self.hit])
        self.assertEqual(result, slm.assess([self.hit, other]))
        group, = result["groups"]
        self.assertEqual({"RW RO RO NONE VERIFIED": 2}, group["flags"])
        self.assertEqual([2, 2], group["observed"]["overlap"])
        self.assertEqual([0, 2], group["observed"]["added"])

    def test_strict_v2(self):
        line = self.hit["receipt"]
        for old, new in [("SLM2", "SLM1"), ("RW RO RO", "RW RW RO"), ("RO RO NONE", "RO RO BOTH"),
                         ("RW RO RO", "UNKNOWN RO UNKNOWN"), ("OVERLAP", "NEW"), ("HYBRID", "ABSOLUTE"),
                         ("VERIFIED", "UNVERIFIED"), ("HIT STRUCTURE", "MISS WRITABLE"),
                         ("HIT STRUCTURE", "UNKNOWN UNVERIFIED"), ("HYBRID", "/private"),
                         ("1 unchecked", "2 unchecked"), ("true true OVERLAP", "false true OVERLAP")]:
            with self.assertRaises(slm.InputError, msg=new):
                slm.assess([dict(self.hit, receipt=line.replace(old, new))])
        for bad in [dict(self.hit, revision=3), dict(self.hit, report="missing"),
                    dict(self.hit, template="absolute"), dict(self.rows[-1], template="absolute"),
                    dict(self.hit, receipt=line + " private"), dict(self.hit, receipt=line[:line.index(" RW")])]:
            with self.assertRaises(slm.InputError):
                slm.assess([bad])
        old = slm.read(Path(__file__).parent / "fixtures/slm-review.json")
        with self.assertRaises(slm.InputError):
            slm.assess(old + self.rows)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid"
            path.write_text('{"slm1":[{"revision":2}]}', encoding="utf-8")
            with self.assertRaises(slm.InputError):
                slm.read(path)

    def test_layers_and_modes(self):
        for m in ("RO", "RW"):
            for s in ("RO", "RW"):
                mode = "RO" if "RO" in (m, s) else "RW"
                for layer in ("NONE", "UPPER", "WORK", "BOTH"):
                    reason = "LAYERED" if layer != "NONE" else "NOT_RO" if mode == "RW" else "OTHER"
                    row = f"SLM2 L2 26 4 1 unchecked true O2 MISS {reason} OTHER true true NONE {m} {s} {mode} {layer} NONE"
                    self.assertTrue(slm.validate(dict(self.hit, receipt=row))["referenced"])
                    wrong = "NOT_RO" if reason != "NOT_RO" else "LAYERED"
                    with self.assertRaises(slm.InputError):
                        slm.assess([dict(self.hit, receipt=row.replace(reason, wrong))])

    def test_primary_missing_or_failed_and_cross_target_context(self):
        repeat = dict(self.hit, attempt="repeat1", scan=9)
        for status in ("missing", "invalid"):
            first = dict(self.hit, report=status, pair="missing", receipt=None)
            group, = slm.assess([repeat, first])["groups"]
            self.assertIsNone(group["observed"]["hits"])
            self.assertEqual((1, 1), (group[status], group["repeats"]))
        other = dict(self.absent, target="O1", template="absolute", scan=1, session=1,
                     receipt=self.absent["receipt"].replace("O2", "O1"))
        self.assertEqual(1, slm.assess([self.hit, other])["main_scans"])
        for change in (dict(grant="yes"), dict(test_build=9), dict(system=4), dict(scan=4), dict(pair="mismatch"),
                       dict(receipt=other["receipt"].replace("1 unchecked", "2 true"))):
            with self.assertRaises(slm.InputError):
                slm.assess([self.hit, dict(other, **change)])

    def control_matrix(self):
        rows = [self.hit, self.absent]
        for i, role in enumerate(("near", "stock", "debug", "clean", "clean"), 3):
            row = dict(self.absent, role=role, host="clean", device=i, vendor=i)
            if role in ("near", "stock"):
                row["receipt"] = ("SLM2 L2 26 4 1 unchecked true O2 MISS OTHER OTHER "
                                  "false false NONE RW RO RO NONE NONE")
            elif role == "debug":
                row["variant"] = "debug"
                row["receipt"] = ("SLM2 L2 26 4 1 unchecked true O2 MISS LAYERED OTHER "
                                  "false false NONE RO RW RO BOTH NONE")
            rows.append(row)
        return rows

    def test_control_labels_cannot_substitute_for_overlay_observations(self):
        rows = self.control_matrix()
        rows[0] = dict(self.hit, receipt=self.hit["receipt"].replace("true true OVERLAP", "true false NEW"))
        decision, = slm.assess(rows)["decisions"]
        self.assertEqual(("pass", "pass"), (decision["observation"], decision["increment"]))
        for role in ("stock", "near", "debug"):
            for reason in ("ABSENT", "HIDDEN", "OTHER"):
                with self.subTest(role=role, reason=reason):
                    absent = self.absent["receipt"].replace("ABSENT", reason)
                    sample = [dict(row, receipt=absent) if row["role"] == role else row for row in rows]
                    result = slm.assess(sample)
                    decision, = result["decisions"]
                    control, = [g for g in result["groups"] if g["group"]["role"] == role]
                    self.assertIsNone(control["negative"]["false_positive"])
                    self.assertIn(role, decision["reasons"])
                    self.assertEqual(("pending", "pending"), (decision["observation"], decision["increment"]))
        debug = next(row for row in rows if row["role"] == "debug")
        decision, = slm.assess([dict(row, receipt=debug["receipt"]) if row["role"] == "near" else row
                                for row in rows])["decisions"]
        self.assertIn("near", decision["reasons"])

    def test_each_repeat_needs_a_primary_slot_for_that_target(self):
        repeat = dict(self.hit, attempt="repeat2", scan=9)
        other = dict(self.absent, target="O1", template="absolute", scan=1, session=1,
                     receipt=self.absent["receipt"].replace("O2", "O1"))
        for rows in ([repeat], [other, repeat], [repeat, self.absent]):
            with self.assertRaises(slm.InputError):
                slm.assess(rows)
        missing = dict(self.hit, report="missing", pair="missing", receipt=None)
        summary = slm.assess([repeat, other, missing])
        self.assertEqual((1, 2), (summary["main_scans"], summary["targets"]))
        self.assertEqual(1, sum(g["missing"] for g in summary["groups"]))

    def test_veto_cannot_be_split_off_by_unregistered_template(self):
        with self.assertRaises(slm.InputError):
            slm.assess(self.control_matrix() + [dict(self.hit, role="near", device=18, template="unknown")])
        for bad in [dict(self.hit, receipt=None, report="missing", pair="same"),
                    dict(self.hit, receipt=None, report="missing", pair="mismatch")]:
            with self.assertRaises(slm.InputError):
                slm.assess([bad])

    def test_increment_and_shared_veto(self):
        groups = {g["group"]["template"]: g for g in slm.assess(self.rows)["groups"]}
        self.assertEqual([1, 1], groups["absolute"]["positive"]["added"])
        self.assertEqual([1, 3], groups["hybrid"]["observed"]["overlap"])
        self.assertEqual([1, 3], groups["hybrid"]["observed"]["unknown"])
        self.assertIsNone(groups["hybrid"]["ordinary"]["added"])
        rows = self.control_matrix()
        result, = slm.assess(rows)["decisions"]
        self.assertEqual(("pass", "pending"), (result["observation"], result["increment"]))
        near = dict(self.hit, device=15, vendor=15, role="near")
        self.assertEqual("reject", slm.assess(rows + [near])["decisions"][0]["increment"])
        ksu = dict(self.rows[1], origin="device", cert="both", device=9)
        for error in ("upgrade", "loss", "duplicate", "attribution", "isolation"):
            decisions = slm.assess(rows + [dict(ksu, error=error)])["decisions"]
            self.assertEqual(2 if error == "isolation" else 1,
                             sum(d["observation"] == "reject" for d in decisions))


if __name__ == "__main__":
    unittest.main()
