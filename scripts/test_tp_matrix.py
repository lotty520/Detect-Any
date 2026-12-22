"""Offline tests with disposable profiles and a fake adb executable."""

import copy
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import tp_certify
import tp_matrix

SCRIPTS = pathlib.Path(__file__).resolve().parent
PROFILE = SCRIPTS / "fixtures/mock-serial.json"
MOCK_PROFILE = json.loads(PROFILE.read_text())
HITS = MOCK_PROFILE["mustHit"]
ROWS = ",".join(item + ":OK:NONE" for item in (
    "C1_PATH C2_MOUNT C3_PROPERTY C4_ENDPOINT C5_APP_FINGERPRINT "
    "C6_MEMORY_MAP C7_CODE_INTEGRITY C8_BEHAVIOR C9_INSTRUMENTATION "
    "C10_VIRTUAL_ENV C11_BEHAVIORAL C12_SCREEN_SHARE"
).split())
ADB = """#!/bin/bash
set -eu
case "$*" in
    *ro.product.model*) echo "Mock Device" ;;
    *ro.build.version.sdk*) echo 36 ;;
    *ro.product.cpu.abi*) echo arm64-v8a ;;
    *"am instrument"*)
        while [ "$1" != scanRun ]; do shift; done
        echo "$2" >> runs
        echo 'OK (1 test)' ;;
    *"logcat -d"*)
        run=$(tail -1 runs)
        echo "SCAN-REPORT v=2 run=$run tier=L2 state=$state valid=true rows=$rows $result END=$run" ;;
esac
"""


class PlanTest(unittest.TestCase):
    def test_catalog(self):
        rows = tp_certify.plan()["targets"]
        expected = [
            ("magisk", "Magisk"), ("ksu", "KernelSU"),
            ("ksunext", "KernelSU-Next"), ("sukisu", "SukiSU-Ultra"),
            ("apatch", "APatch"), ("zygisknext", "ZygiskNext"),
            ("rezygisk", "ReZygisk"), ("lsposed", "LSPosed"),
            ("lspatch", "LSPatch"), ("trickystore", "TrickyStore"),
            ("susfs", "susfs"), ("shamiko", "Shamiko"), ("pif", "PIF fork"),
        ]
        actual = [(key, row["name"]) for key, row in rows.items()]
        self.assertEqual(actual, expected)

    def test_bad_plan(self):
        plan = tp_certify.plan()
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "plan.json"
            for mutate in (
                lambda p: p.pop("version"),
                lambda p: p["targets"].pop("ksu"),
                lambda p: p["targets"]["ksu"].pop("baseline"),
                lambda p: p["targets"]["ksu"].update(name="Magisk"),
                lambda p: p["targets"]["ksu"].update(runtime={"na": "unknown"}),
            ):
                bad = copy.deepcopy(plan)
                mutate(bad)
                path.write_text(json.dumps(bad))
                with self.assertRaises(tp_certify.InputError):
                    tp_certify.plan(path)
            path.write_text('{"ksu":1,"ksu":2}')
            with self.assertRaisesRegex(tp_certify.InputError, "Duplicate key"):
                tp_certify.plan(path)


class DeviceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        scripts = self.root / "scripts"
        (scripts / "tp-profiles").mkdir(parents=True)
        for name in ("tp_certify.sh", "certify_scan.sh", "validate_scan.awk",
                     "tp_plan.json"):
            shutil.copy(SCRIPTS / name, scripts)
        for path in ("debug/app-debug.apk", "androidTest/debug/app-debug-androidTest.apk"):
            apk = self.root / "app/build/outputs/apk" / path
            apk.parent.mkdir(parents=True)
            apk.write_bytes(b"fixture")
        for path in SCRIPTS.glob("tp_*.py"):
            shutil.copy(path, scripts)
        self.profile = scripts / "tp-profiles" / PROFILE.name
        shutil.copy(PROFILE, self.profile)
        adb = self.root / "adb"
        adb.write_text(ADB)
        adb.chmod(0o700)

    def scan(self, hits, score=84, verdict="true", args=(), rows=ROWS):
        env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}",
                   rows=rows, state="LIMITED" if "DEGRADED" in rows else "COMPLETE",
                   result=f"score={score} conclusive={verdict} "
                   f"findings={len(hits)} " + ";".join(hits))
        return subprocess.run(
            ["/bin/bash", "scripts/tp_certify.sh", PROFILE.stem, *args],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=10,
        )

    def test_record_once(self):
        rows = ROWS.replace("C4_ENDPOINT:OK:NONE", "C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT")
        args = ("--record", "test.json")
        result = self.scan(HITS + ["automation.unknown.privateMarker(C)"], args=args, rows=rows)
        self.assertEqual(result.returncode, 0, result.stderr)
        raw = (self.root / "test.json").read_text()
        sample = json.loads(raw)
        self.assertEqual(sample["schema"], 1)
        self.assertNotIn("apatchDiagnostic", sample)
        self.assertEqual(sample["coverage"], "C4_PLATFORM_LIMIT")
        self.assertEqual(sample["hits"], sorted(HITS))
        self.assertEqual(sample["count"], 6)
        self.assertEqual(sample["cases"], {})
        for marker in (PROFILE.stem, str(self.root), "privateMarker", "SCAN-REPORT"):
            self.assertNotIn(marker, raw + result.stderr + result.stdout)
        self.assertEqual(self.scan([], args=args).returncode, 3)
        self.assertEqual(len((self.root / "runs").read_text().splitlines()), 1)

    def test_path_limit_round_trip(self):
        rows = ROWS.replace("C1_PATH:OK:NONE", "C1_PATH:DEGRADED:PLATFORM_LIMIT")
        for index, label in enumerate(("C1_PLATFORM_LIMIT", "C1_C4_PLATFORM_LIMIT")):
            filename = f"path{index}.json"
            result = self.scan(HITS, args=("--record", filename), rows=rows)
            self.assertEqual(result.returncode, 0, result.stderr)
            sample = json.loads((self.root / filename).read_text())
            self.assertEqual(sample["coverage"], label)
            self.assertIn(label, tp_matrix.render([sample]))
            rows = rows.replace("C4_ENDPOINT:OK:NONE", "C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT")

    def test_diagnostic_scan(self):
        good = "APATCH-DIAG v=1 run=$run abi=arm64-v8a outcome=NO_MATCH reason=NATIVE_ERROR errno=2 END=$run"
        hit = good.replace("NO_MATCH reason=NATIVE_ERROR errno=2", "MATCH reason=NONE errno=-")
        limited = ROWS.replace("C4_ENDPOINT:OK:NONE", "C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT")
        for i, (line, reason) in enumerate((
            (good, "NATIVE_ERROR"), (good.replace("$run", "stale"), "MISSING"),
            (good + '"\necho "' + good, "INVALID"), (good.split(" END=")[0], "INVALID"),
            (good.replace("arm64-v8a", "armeabi-v7a"), "INVALID"), (hit, "INVALID"),
            (good.replace("errno=2", "errno=privateMarker"), "INVALID"),
            (good.replace("errno=2", "errno=4096"), "INVALID"), (hit, "NONE"),
        )):
            adb = ADB.replace('echo "SCAN-REPORT', 'echo "' + line + '"\n        echo "SCAN-REPORT')
            adb = adb.replace('while [', '[[ "$*" == *"apatchDiagnostic 1"* ]] || exit 1\n        while [')
            (self.root / "adb").write_text(adb)
            dest = f"diag{i}.json"
            hits = HITS + [tp_certify.APATCH_HIT] if reason == "NONE" else HITS
            result = self.scan(hits, args=("--record-diagnostics", dest),
                               rows=limited if i % 2 else ROWS)
            self.assertEqual(result.returncode, 0, result.stderr)
            raw = (self.root / dest).read_text()
            sample = json.loads(raw)
            self.assertEqual(sample["schema"], 2)
            self.assertEqual(sample["apatchDiagnostic"]["reason"], reason, result.stdout)
            self.assertIn("Device pass rate 1/1", tp_matrix.render([sample]))
            for marker in ("privateMarker", PROFILE.stem, "SCAN-REPORT", "scan_"):
                self.assertNotIn(marker, raw + result.stdout + result.stderr)
        self.assertEqual(len((self.root / "runs").read_text().splitlines()), i + 1)

    def test_diagnostic_exit_codes(self):
        timeout = ROWS.replace("C9_INSTRUMENTATION:OK:NONE", "C9_INSTRUMENTATION:BLOCKED:TIMEOUT")
        for code in (1, 2, 3):
            if code == 2:
                self.profile.unlink()
            dest = f"exit{code}.json"
            result = self.scan([], args=("--record-diagnostics", dest), rows=timeout if code == 3 else ROWS)
            self.assertEqual(result.returncode, code, result.stderr)
            sample = json.loads((self.root / dest).read_text())
            self.assertEqual(sample["apatchDiagnostic"]["reason"], "SCAN_INVALID" if code == 3 else "MISSING")
            tp_matrix.render([sample])
        (self.root / "adb").write_text(ADB.replace("OK (1 test)", "FAILURES!!!"))
        result = self.scan(HITS, args=("--record-diagnostics", "failed.json"))
        self.assertEqual(result.returncode, 3)
        self.assertIn("SCAN_INVALID", (self.root / "failed.json").read_text())

    def test_invalid_scan(self):
        for index, rows in enumerate((
            ROWS.replace("C9_INSTRUMENTATION:OK:NONE", "C9_INSTRUMENTATION:BLOCKED:TIMEOUT"),
            ROWS,
        )):
            if index:
                (self.root / "adb").write_text(ADB.replace(" END=$run", ""))
            dest = f"test{index}.json"
            result = self.scan([], args=("--record", dest), rows=rows)
            self.assertEqual(result.returncode, 3)
            self.assertNotIn("[MISS]", result.stdout)
            data = json.loads((self.root / dest).read_text())
            self.assertEqual(data["coverage"], "INVALID")
            self.assertIsNone(data["score"])
            self.assertEqual(set(data["checks"]["items"].values()), {None})
            data["cases"] = {"sukisu.install": dict(FACT)}
            self.assertIn("Invalid · Invalid run", tp_matrix.render([data]))

    def test_thresholds_and_identity(self):
        for score, verdict, code in ((49, "true", 1), (50, "false", 1),
                                     (50, "true", 0), (84, "true", 0)):
            result = self.scan(HITS, score, verdict)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(result.stdout.count("[HIT]"), 5)
        self.profile.write_text(json.dumps(dict(MOCK_PROFILE, mustConclusive=False)))
        self.assertEqual(self.scan(HITS, 50, "false").returncode, 0)
        self.profile.unlink()
        self.assertEqual(self.scan(HITS).returncode, 2)
        (self.profile.parent / "mock device.json").write_text(PROFILE.read_text())
        self.assertEqual(self.scan(HITS).returncode, 0)

    def test_invalid_profile(self):
        values = ["", "{", "[]", '{"model":1,"model":2}', "{}"]
        for key, invalid in {
            "model": ["", "wrong"], "serial": ["wrong", None],
            "minScore": [True, -1, 101, 50.0], "mustConclusive": [1, "true"],
            "mustHit": [[], HITS * 2, ["x(B)", "x(A)"], ["(A)"], ["x(D)"]],
        }.items():
            values.extend(json.dumps({**MOCK_PROFILE, key: v}) for v in invalid)
        for data in values:
            self.profile.write_text(data)
            result = self.scan(HITS)
            self.assertEqual(result.returncode, 3)
            self.assertNotIn("CERTIFIED", result.stdout)
            self.assertNotIn("[MISS]", result.stdout)

    def test_no_interpreter(self):
        (self.root / "dirname").symlink_to(shutil.which("dirname"))
        result = subprocess.run(
            ["/bin/bash", "scripts/tp_certify.sh", "offline"],
            cwd=self.root, env={"PATH": str(self.root)},
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 3)
        self.assertIn("Python", result.stderr)
        self.assertFalse((self.root / "runs").exists())

    def test_layout(self):
        for label, data in (
            ("original", PROFILE.read_text()),
            ("compact", json.dumps(MOCK_PROFILE, separators=(",", ":"))),
            ("reordered", json.dumps(dict(reversed(MOCK_PROFILE.items())), indent=4)),
        ):
            with self.subTest(layout=label):
                self.profile.write_text(data)
                result = self.scan(HITS[:1])
                self.assertEqual((result.returncode, result.stdout.count("[HIT]"),
                                  result.stdout.count("[MISS]")), (1, 1, 4))

    def test_exact(self):
        self.profile.write_text(json.dumps(dict(MOCK_PROFILE, mustHit=["app.ksu(B)"]),
                                           indent=2))
        for hits in (["app.ksunext(B)"], ["app.ksu(C)"],
                     ["app.ksunext(B)", "app.ksu(C)"] * 2):
            with self.subTest(hits=hits):
                self.assertEqual(self.scan(hits).returncode, 1)
        result = self.scan(["app.ksu(B)"] * 2)
        self.assertEqual((result.returncode, result.stdout.count("[HIT]")), (0, 1))


FACT = dict(version="13250", proof="E-001", enabled=None, available=True)
COMBO = dict(id="susfs-shamiko", proof="E-003", susfs="2.3.0",
             shamiko="1.2.5-414", full=True)


def mock_scan(index: int = 100) -> dict:
    """Simulate the device input branch in memory for matrix tests only."""
    cases = {
        "sukisu.install": dict(FACT),
        "apatch.install": dict(FACT, proof="E-002"),
    }
    for number, target in enumerate(
        ("apatch", "zygisknext", "lsposed", "trickystore"), start=3
    ):
        cases[f"{target}.runtime"] = dict(
            FACT, proof=f"E-{number:03}", enabled=True,
            available=False if number in (4, 5) else None,
        )
    return dict(
        schema=1, plan=tp_certify.fingerprint(tp_certify.plan()),
        run=f"{index:032x}", date="2025-01-01", source="device",
        method="instrumented-L2-v2", model=MOCK_PROFILE["model"],
        api=36, abi="arm64-v8a", apk="b" * 64, testApk="c" * 64,
        policy="2025-01-01", rules=1, db=19, coverage="C4_PLATFORM_LIMIT",
        score=84, conclusive=True, count=10, hits=sorted(HITS),
        checks=dict(items=dict.fromkeys(HITS, True), minScore=50,
                    mustConclusive=True),
        cases=cases, combination=None, exit=0,
    )


def fixture(index: int, miss: bool = False) -> dict:
    row = mock_scan(index)
    row["cases"] = {"sukisu.install": dict(FACT)}
    if miss:
        row["hits"].remove("app.sukisu(B)")
        row["checks"]["items"]["app.sukisu(B)"] = False
        row["exit"] = 1
    return row


class MatrixTest(unittest.TestCase):
    def test_path_and_socket_limits_exclude_dependent_cases(self):
        row = fixture(1)
        row["cases"]["zygisknext.install"] = dict(FACT)
        row["cases"]["lsposed.runtime"] = dict(FACT, enabled=True)
        for state in ("C1_PLATFORM_LIMIT", "C1_C4_PLATFORM_LIMIT"):
            row["coverage"] = state
            report = tp_matrix.render([row])
            self.assertIn("Invalid · C1 PLATFORM_LIMIT", report)
            self.assertEqual("Invalid · C4 PLATFORM_LIMIT" in report, state == "C1_C4_PLATFORM_LIMIT")
            self.assertIn("SukiSU-Ultra | Hit | Pending | Pending", report)

    def test_original_plan_only_matches_the_english_translation(self):
        row = mock_scan()
        original = dict(row, plan=tp_matrix._ORIGINAL_V1)
        self.assertEqual(tp_matrix.render([row]), tp_matrix.render([original]))
        changed = tp_certify.plan()
        changed["combination"]["minScore"] += 1
        with self.assertRaisesRegex(tp_certify.InputError, "plan"):
            tp_matrix._validate(original, changed)

    def test_runtime_evidence_is_separate_from_detection(self):
        rows = [mock_scan(1), mock_scan(2)]
        report = tp_matrix.render(rows)
        self.assertIn("Independently confirmed running 4 (APatch, ZygiskNext, LSPosed, TrickyStore)", report)
        self.assertIn("runtime Coverage 0/13", report)
        self.assertEqual(report.count("E-003 · Runtime confirmed · Pending · Channel unverified"), 2)
        self.assertEqual(report.count("Runtime confirmed · Invalid · C4 PLATFORM_LIMIT"), 4)
        self.assertEqual(report.count("E-006 · Runtime confirmed · Pending"), 2)
        for field in ("proof", "enabled", "version"):
            row = fixture(1)
            row["cases"]["apatch.runtime"] = {
                **FACT, "enabled": True, field: None}
            self.assertNotIn("Runtime confirmed", tp_matrix.render([row]))
            self.assertNotIn("Independently confirmed running", tp_matrix.render([row]))

    def test_coverage_and_layers(self):
        row = fixture(1)
        row["cases"]["lsposed.runtime"] = dict(FACT, enabled=True)
        row["cases"]["apatch.runtime"] = dict(FACT, enabled=None)
        row["cases"]["apatch.hidden"] = dict(FACT, enabled=True)
        row["cases"]["susfs.runtime"] = dict(FACT, enabled=True)
        report = tp_matrix.render([row])
        self.assertIn("SukiSU-Ultra | Hit | Pending | Pending", report)
        self.assertIn("Invalid · C4 PLATFORM_LIMIT", report)
        self.assertIn("Pending · Runtime state unverified", report)
        self.assertIn("Pending · Combination unverified", report)
        self.assertIn("N/A · API > 28", report)
        row["coverage"] = "COMPLETE"
        self.assertIn("Miss · missing sock.lsposed(C)", tp_matrix.render([row]))
        row["hits"] = sorted(row["hits"] + ["sock.lsposed(C)"])
        self.assertIn("LSPosed | Pending | Hit", tp_matrix.render([row]))

    def test_evidence_admission(self):
        sample = mock_scan()
        self.assertIn("Coverage 2/13", tp_matrix.render([sample]))
        for key in ("db", "policy", "rules", "version", "proof", "available"):
            row = fixture(1)
            obj = row if key in row else row["cases"]["sukisu.install"]
            obj[key] = None
            report = tp_matrix.render([row])
            self.assertIn("Device pass rate 1/1", report)
            self.assertNotIn("Hit", report)
            self.assertNotIn("Miss", report)
        sample["cases"] = {}
        self.assertIn("Coverage 0/13", tp_matrix.render([sample]))
        for source in ("synthetic", "negative", "history"):
            report = tp_matrix.render([dict(fixture(1), source=source)])
            self.assertIn("unavailable", report)
            self.assertNotIn("Hit", report)

    def test_mixed_and_duplicate(self):
        hit, miss, invalid, pending = fixture(1), fixture(2, True), fixture(3), fixture(4)
        invalid["cases"]["sukisu.install"]["available"] = False
        pending["cases"]["sukisu.install"]["proof"] = None
        batch = [hit, miss, invalid, pending]
        report = tp_matrix.render(batch)
        self.assertEqual(report, tp_matrix.render([hit, *reversed(batch)]))
        self.assertIn("hit rate 1/2 (50%), Invalid 1, Pending 1", report)
        self.assertIn("Coverage 1/13, targets hit 1/13", report)
        self.assertIn("Miss · missing app.sukisu(B)", report)
        other = dict(hit, cases={"apatch.install": dict(FACT)})
        self.assertIn("Coverage 2/13", tp_matrix.render([other, hit]))
        for conflict in (dict(hit, db=20), dict(hit, cases={
                "sukisu.install": dict(FACT, proof="E-004")})):
            with self.assertRaisesRegex(tp_certify.InputError, "conflict"):
                tp_matrix.render([hit, conflict])

    def test_diagnostic_groups(self):
        def record(index, matched=False):
            row = fixture(index)
            row["cases"] = {"apatch.runtime": dict(FACT, enabled=True)}
            row["schema"] = 2
            row["apatchDiagnostic"] = dict(
                processAbi="arm64-v8a", outcome="MATCH" if matched else "NO_MATCH",
                reason="NONE" if matched else "NATIVE_ERROR", errno=None if matched else 2,
                context="authorized-control", channelProof="E-034")
            if matched:
                row["hits"] = sorted([*row["hits"], tp_certify.APATCH_HIT])
            return row

        hit, miss, ordinary = record(1, True), record(2), record(3)
        ordinary["apatchDiagnostic"].update(context="ordinary", channelProof=None)
        rows = [hit, miss, ordinary, mock_scan()]
        report = tp_matrix.render(rows)
        self.assertEqual(report, tp_matrix.render([miss, *reversed(rows)]))
        self.assertIn("runtime authorized-control arm64-v8a · apatch.runtime · 13250 hit rate 1/2", report)
        self.assertIn("runtime ordinary arm64-v8a · apatch.runtime · 13250 hit rate unavailable", report)
        self.assertIn("APatch diagnostic unknown", report)
        self.assertIn("missing behavior.apatch_supercall(B)", report)
        for outcome, reason, abi in (("UNSUPPORTED", "ABI", "armeabi-v7a"),
                                     ("NOT_RUN", "CONFIG", "arm64-v8a"),
                                     ("NOT_RUN", "GATED", "arm64-v8a"),
                                     ("UNKNOWN", "MISSING", "unknown")):
            row = record(4)
            row["apatchDiagnostic"].update(outcome=outcome, reason=reason,
                                            processAbi=abi, errno=None)
            summary = tp_matrix.render([row])
            self.assertIn("Pending 1" if outcome == "UNKNOWN" else "Invalid 1", summary)
            self.assertNotIn("Miss", summary)

    def test_invalid_diagnostics(self):
        hit = tp_certify.APATCH_HIT
        wrong = "behavior.apatch_supercall(C)"
        for line, items in (("arm64-v8a NO_MATCH OTHER_RETURN -", [wrong]),
                            ("arm64-v8a MATCH NONE -", [hit, wrong]),
                            ("arm64-v8a MATCH NONE -", [hit, hit])):
            self.assertEqual(tp_certify._diagnostic(line, False, items)["reason"], "INVALID")
        valid = dict(processAbi="arm64-v8a", outcome="NO_MATCH", reason="NATIVE_ERROR",
                     errno=2, context="ordinary", channelProof=None)
        row = dict(fixture(1), schema=2, apatchDiagnostic=valid)
        for change in (dict(extra="private"), dict(context="private"), dict(errno=True),
                       dict(errno=4096), dict(errno=0), dict(reason=[]), dict(outcome=[]),
                       dict(outcome="MATCH", reason="NONE", errno=None),
                       dict(channelProof="private"), dict(processAbi="armeabi-v7a")):
            with self.assertRaises(tp_certify.InputError):
                tp_matrix.render([dict(row, apatchDiagnostic={**valid, **change})])
        with self.assertRaises(tp_certify.InputError):
            tp_matrix.render([row, dict(row, schema=1)])
        with self.assertRaises(tp_certify.InputError):
            tp_matrix.render([row, dict(row, apatchDiagnostic=dict(valid, errno=1))])

    def test_version_groups(self):
        for key, value in (("db", 20), ("rules", 2), ("policy", "2026-12-19"),
                           ("apk", "0"*64), ("testApk", "1"*64), ("api", 35),
                           ("coverage", "COMPLETE"), ("version", "13251")):
            changed = fixture(2, True)
            target = changed if key in changed else changed["cases"]["sukisu.install"]
            target[key] = value
            report = tp_matrix.render([fixture(1), changed])
            self.assertIn("hit rate 0/1", report)
            self.assertIn("hit rate 1/1", report)
        self.assertIn("unavailable", tp_matrix.render([]))

    def test_combination(self):
        batch = [dict(fixture(i, i == 1), combination=dict(COMBO)) for i in range(20)]
        pair = tp_matrix.render(batch[:2])
        self.assertIn("Combination detection 2/2", pair)
        self.assertIn("Device pass rate 1/2", pair)
        self.assertIn("missing app.sukisu(B)", pair)
        for end in (3, 4):
            batch[-end].update(score=49, exit=1)
            for row in batch[-2:]:
                row.update(conclusive=False, exit=1)
            self.assertIn("17/20 (85%) ≥85%" if end == 3 else "16/20 (80%) <85%",
                          tp_matrix.render(batch))
        for field in ("proof", "susfs", "shamiko", "full"):
            row = dict(batch[0], combination={**COMBO, field: None})
            self.assertIn("Combination detection unavailable", tp_matrix.render([row]))

    def test_cli_privacy_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            def replay(*paths):
                return subprocess.run(
                    [shutil.which("python3"), "-B", str(SCRIPTS / "tp_matrix.py"), *paths],
                    cwd=root, capture_output=True, text=True, timeout=5, env={"PATH": ""})
            path = root / "privateMarker.json"
            path.write_text(json.dumps(dict(fixture(1), source="synthetic")))
            sample = root / "mock-scan.json"
            sample.write_text(json.dumps(mock_scan()))
            first = replay(path, sample)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout, replay(sample, path).stdout)
            self.assertEqual(first.stdout.count("Device pass rate 1/1"), 1)
            secret = "SCAN-REPORT privateMarker /private/path " + PROFILE.stem
            for changes in (dict(serial=secret), dict(hits=["automation.unknown.privateMarker(C)"]),
                            dict(model=secret), dict(plan="a"*64), dict(exit=1), dict(db=True),
                            dict(cases={"sukisu.install": dict(FACT, proof=secret)}),
                            dict(cases={"sukisu.install": dict(FACT, version="v1.x")})):
                path.write_text(json.dumps(dict(fixture(1), **changes)))
                result = replay(sample, path)
                self.assertEqual((result.returncode, result.stdout), (3, ""))
                for marker in (PROFILE.stem, "privateMarker", "SCAN-REPORT", "/private/"):
                    self.assertNotIn(marker, result.stderr + first.stdout + first.stderr)


if __name__ == "__main__":
    unittest.main()
