"""Test the assessment with synthetic records only. Never access devices or real logs."""

import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

import debug_assessment as audit
import tp_certify as tp

_UNDEFINED_RATE = "\u4e0d\u53ef\u8ba1\u7b97"
_SCRIPTS = pathlib.Path(__file__).resolve().parent
_FIXTURE = _SCRIPTS / "fixtures/debug-assessment.json"


def _scan(number: int = 1) -> dict:
    # Model verified identities in memory only. Never archive these as real sessions.
    row = audit.load_records(_FIXTURE)[0]
    row.update(session=f"S{number:04d}", source="current", apk="a" * 64)
    row["channels"] = row["channels"][:1]
    row["channels"][0]["proof"] = "tool"
    return row


def _runner() -> dict:
    row = _scan()
    row.update(method="instrumented", test_apk="b" * 64)
    entries = ",".join(row["report"]["rows"])
    line = (
        "SCAN-REPORT v=2 run=S0001-active-1 tier=L2 state=COMPLETE "
        f"valid=true rows={entries} score=50 conclusive=true findings=2 "
        "frida.maps.frida-agent(B);frida.external_mapping(B) "
        "END=S0001-active-1"
    )
    row["report"]["v2"] = [line]
    return row


def _silent(number: int, read: str = "ok") -> dict:
    row = _scan(number)
    row["report"].update(score=0, conclusive=False, evidence=[])
    observation = "negative" if read == "ok" else "unknown"
    row["channels"][0].update(observed=observation, read=read, indices=[])
    return row


def _only_group(*rows: dict) -> dict:
    group, = audit.summarize(list(rows))["groups"]
    return group


def _by_target(group: dict) -> dict:
    return {c["target"]: c for c in group["channels"]}


def _observation(target: str, truth: str, **updates: object) -> dict:
    status = {"present": "positive", "absent": "negative", "unknown": "unknown"}
    base = dict(target=target, truth=truth, expected=status[truth],
                observed=status[truth], read="ok", indices=[], thread="any",
                duration="sustained", match="matched", proof="control")
    base.update(updates)
    return base


class RecordTest(unittest.TestCase):
    def test_missing_fields_invalid_types_and_untrusted_keys(self):
        with self.assertRaisesRegex(tp.InputError, "proof"):
            replay = audit.load_records(_FIXTURE)[0]
            audit.merge([dict(replay, source="current")])
        for field, bad in (
            ("api", True), ("primary", 0), ("scenario", []),
            ("session", "not-anonymous"), ("schema", 1.0),
            ("apk", "device-label"), ("source", "other"),
        ):
            row = _scan()
            row[field] = bad
            with self.assertRaisesRegex(tp.InputError, field):
                audit.merge([row])
        row = _scan()
        del row["channels"][0]["truth"]
        with self.assertRaisesRegex(tp.InputError, r"channels\[0\].truth"):
            audit.merge([row])
        row = _scan()
        row["channels"][0]["private-field"] = "private-marker"
        with self.assertRaises(tp.InputError) as caught:
            audit.merge([row])
        self.assertNotIn("private", str(caught.exception))

    def test_duplicate_json_and_bad_index_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "input.json"
            path.write_text('[{"scan":1,"scan":2}]', encoding="utf-8")
            with self.assertRaises(tp.InputError):
                audit.load_records(path)
        for indices in ([1, 1], [True], [2], [-1], []):
            row = _scan()
            row["channels"][0]["indices"] = indices
            with self.assertRaisesRegex(tp.InputError, "indices"):
                audit.merge([row])

    def test_plan_coverage_and_results_have_distinct_exclusions(self):
        row = _scan()
        report = row["report"]
        self.assertIsNone(audit.scan_issue(row))
        for index in (0, 3):
            report["rows"][index] = report["rows"][index].replace(
                "OK:NONE", "DEGRADED:PLATFORM_LIMIT")
            report["state"] = "LIMITED"
            self.assertIsNone(audit.scan_issue(row))
        report["state"] = "COMPLETE"
        self.assertEqual("inconsistent_coverage", audit.scan_issue(row))
        report["rows"][8] = "C9_INSTRUMENTATION:DEGRADED:PLATFORM_LIMIT"
        self.assertEqual("incomplete", audit.scan_issue(row))
        report["rows"][8] = "C9_INSTRUMENTATION:BLOCKED:TIMEOUT"
        self.assertEqual("timeout", audit.scan_issue(row))
        report["rows"][8] = report["rows"][0]
        self.assertEqual("wrong_collectors", audit.scan_issue(row))
        report["rows"].pop()
        self.assertEqual("wrong_collectors", audit.scan_issue(row))
        report["valid"] = False
        self.assertEqual("invalid_plan", audit.scan_issue(row))
        row["report"] = None
        self.assertEqual("missing", audit.scan_issue(row))

    def test_v2_requires_exactly_one_matching_record(self):
        row = _runner()
        valid = row["report"]["v2"][0]
        self.assertIsNone(audit.scan_issue(audit.merge([row])[0]))
        # Use the same redacted sample as the certification script.
        result = subprocess.run(
            ["awk", "-v", "run=S0001-active-1", "-f",
             str(_SCRIPTS / "validate_scan.awk")],
            input=valid + "\n", text=True, capture_output=True, check=False,
        )
        self.assertEqual(0, result.returncode)
        for invalid in (
            [], [valid, valid], [valid.replace("v=2", "v=3")],
            [valid.replace("score=50", "score=49")],
            [valid.replace("findings=2", "findings=1")],
            [valid.replace("S0001", "S0002")], [valid[:-1]],
            [valid.replace("C9_INSTRUMENTATION", "C8_BEHAVIOR")],
        ):
            row["report"]["v2"] = invalid
            self.assertEqual("invalid_v2", audit.scan_issue(row))

    def test_time_and_object_mismatch_are_not_absence(self):
        channel = _scan()["channels"][0]
        self.assertIsNone(audit.channel_issue(channel))
        for field, value, reason in (
            ("truth", "unknown", "unconfirmed"),
            ("proof", "none", "unconfirmed"),
            ("match", "wrong_process", "wrong_process"),
            ("match", "outside_window", "outside_window"),
            ("expected", "unknown", "missing_expectation"),
        ):
            candidate = dict(channel, **{field: value})
            self.assertEqual(reason, audit.channel_issue(candidate))

    def test_primary_conflict_and_partial_import(self):
        first = _scan()
        second = copy.deepcopy(first)
        second["channels"][0].update(target="external", indices=[1])
        merged = audit.merge([second, first, first])
        self.assertEqual(1, len(merged))
        self.assertEqual(2, len(merged[0]["channels"]))
        with self.assertRaisesRegex(tp.InputError, "primary"):
            audit.merge([first, dict(second, scan=2, primary=2)])
        second["report"]["score"] = 57
        with self.assertRaisesRegex(tp.InputError, "report"):
            audit.merge([first, second])
        conflict = copy.deepcopy(first)
        conflict["channels"][0]["truth"] = "absent"
        with self.assertRaisesRegex(tp.InputError, "channels"):
            audit.merge([first, conflict])


class StatisticsTest(unittest.TestCase):
    def test_separate_targets_do_not_inflate_session_count(self):
        row = _scan()
        other = copy.deepcopy(row)
        other["channels"][0].update(target="external", indices=[1])
        later = dict(other, scan=2)
        last = dict(other, scan=3)
        group = _only_group(later, row, other, last, other)
        self.assertEqual(1, group["attempts"])
        self.assertEqual(1, group["shared_origins"])
        self.assertEqual({"repeat": 2}, group["excluded"])
        targets = _by_target(group)
        self.assertEqual({"external", "agent"}, set(targets))
        self.assertTrue(all(c["hits"] == 1 for c in targets.values()))

    def test_distinct_denominators_and_failed_first_attempt(self):
        failed = dict(_silent(4, "unknown"), result="timeout", report=None)
        repeat = dict(_scan(4), scan=2)
        rows = [_scan(), _silent(2), _silent(3, "unreadable"), failed, repeat]
        group = _only_group(*rows)
        self.assertEqual(group, _only_group(*reversed(rows), *rows))
        self.assertEqual(4, group["attempts"])
        self.assertEqual(3, group["valid_reports"])
        self.assertEqual("3/4", group["valid_report_rate"])
        self.assertEqual({"timeout": 1}, group["invalid"])
        self.assertEqual({"repeat": 1}, group["excluded"])
        agent = _by_target(group)["agent"]
        self.assertEqual("1/2", agent["detection"])
        self.assertEqual("1/3", agent["end_to_end"])
        self.assertEqual(1, agent["misses"])
        self.assertEqual({"unreadable": 1}, agent["undecidable"])
        self.assertEqual({"repeat": 1, "timeout": 1}, agent["excluded"])
        self.assertEqual(_UNDEFINED_RATE, agent["false_positive_rate"])

    def test_false_positives_survive_unreliable_read(self):
        rows = [_silent(1), _scan(2), _silent(3, "blocked")]
        for row in rows:
            row["channels"][0].update(truth="absent", expected="negative")
        rows[1]["channels"][0]["read"] = "ambiguous"
        agent = _by_target(_only_group(*rows))["agent"]
        self.assertEqual(3, agent["negatives"])
        self.assertEqual("1/2", agent["false_positive_rate"])
        self.assertEqual({"frida.maps.frida-agent": 1}, agent["false_sources"])
        self.assertEqual({"blocked": 1}, agent["undecidable"])
        self.assertEqual(_UNDEFINED_RATE, agent["detection"])
        rows[1]["channels"][0].update(observed="negative", indices=[])
        with self.assertRaisesRegex(tp.InputError, "observed"):
            audit.summarize(rows)

    def test_wrong_family_grade_risk_and_unverified_observations(self):
        family, grade, risk, stale = [_scan(i) for i in range(1, 5)]
        family["channels"][0]["indices"] = [1]
        grade["report"]["evidence"][0]["grade"] = "A"
        risk["report"]["evidence"][0]["risk"] = "R204"
        stale["channels"][0]["read"] = "expired"
        group = _only_group(family, grade, risk, stale)
        agent = _by_target(group)["agent"]
        self.assertEqual(3, agent["wrong_attribution"])
        self.assertEqual(3, agent["misses"])
        self.assertEqual({"expired": 1}, agent["undecidable"])
        self.assertEqual("0/3", agent["detection"])
        self.assertEqual("0/4", agent["end_to_end"])

    def test_no_admissible_positive_and_separate_coverage(self):
        rows = [_scan(i) for i in range(1, 7)]
        rows[0]["channels"][0]["match"] = "outside_window"
        rows[1]["channels"][0]["proof"] = "inventory"
        rows[2]["channels"][0]["truth"] = "unknown"
        rows[3]["channels"][0]["match"] = "wrong_process"
        rows[4]["channels"][0].update(expected="not_applicable",
                                      read="unsupported")
        rows[5]["report"]["valid"] = False
        for n, indices in enumerate(((0,), (3,), (0, 3))):
            report = rows[n]["report"]
            report["state"] = "LIMITED"
            for i in indices:
                report["rows"][i] = report["rows"][i].replace(
                    "OK:NONE", "DEGRADED:PLATFORM_LIMIT")
        group = _only_group(*rows)
        self.assertEqual({"COMPLETE": 2, "C1_PLATFORM_LIMIT": 1,
                          "C4_PLATFORM_LIMIT": 1, "C1_C4_PLATFORM_LIMIT": 1},
                         group["coverage"])
        agent = _by_target(group)["agent"]
        self.assertEqual({
            "outside_window": 1, "scope_mismatch": 1, "wrong_process": 1,
            "unconfirmed": 1, "not_applicable": 1, "invalid_plan": 1,
        }, agent["excluded"])
        self.assertEqual(_UNDEFINED_RATE, agent["end_to_end"])
        self.assertEqual(0, agent["misses"])

    def test_replay_unknown_build_and_not_run_do_not_add_attempts(self):
        samples = audit.load_records(_FIXTURE)
        group = _only_group(*samples)
        self.assertEqual({"replay": 1}, group["excluded"])
        self.assertEqual(1, group["shared_origins"])
        self.assertEqual(4, len(group["channels"]))
        self.assertEqual({"groups": []}, audit.summarize([]))
        for bad in (
            dict(_scan(), variant="unsigned_release"), dict(_scan(), apk=None),
            dict(_scan(), db=None), dict(_scan(), abi="unknown"),
            dict(_runner(), test_apk=None), dict(_scan(), declared=False),
            dict(_silent(1), result="not_run", report=None),
            dict(_silent(1), result="unauthorized", report=None),
            dict(_scan(), tier="L1"), dict(_scan(), tier="L3"), *samples,
        ):
            group = _only_group(bad)
            self.assertEqual(0, group["attempts"])
            self.assertEqual(_UNDEFINED_RATE, group["valid_report_rate"])
            agent = _by_target(group)["agent"]
            self.assertEqual(_UNDEFINED_RATE, agent["end_to_end"])

    def test_build_method_platform_and_phase_remain_distinct(self):
        rows = [_scan(), _runner()]
        for n, (key, value) in enumerate((
            ("source", "archive"), ("api", 36), ("abi", "armeabi-v7a"),
            ("device", "pixel8"), ("db", 27), ("rules", 4),
            ("scenario", "agent"), ("tool_version", "17.26.2"),
            ("phase", "restart"), ("variant", "signed_release"),
            ("load", "cold"), ("apk", "c" * 64),
        ), start=2):
            rows.append(dict(_scan(n), **{key: value}))
        result = audit.summarize(rows)
        self.assertEqual(len(rows), len(result["groups"]))
        self.assertEqual(result, audit.summarize(rows[::-1] + rows))
        self.assertTrue(all(g["valid_reports"] == 1 for g in result["groups"]))

    def test_cli_rejects_whole_batch_without_private_fields(self):
        command = [sys.executable, "-B", str(_SCRIPTS / "debug_assessment.py")]
        result = subprocess.run(command + [str(_FIXTURE)] * 2,
                                capture_output=True, text=True, check=True)
        self.assertEqual(audit.summarize(audit.load_records(_FIXTURE)),
                         json.loads(result.stdout))
        self.assertNotIn("S0001", result.stdout)
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "private-marker"
            conflict = audit.load_records(_FIXTURE)
            conflict[0]["report"]["score"] = 0
            for blob in (None, "[", '[{"private-marker": 0}]',
                         "[" + "9" * 5000 + "]", json.dumps(conflict)):
                if blob is not None:
                    path.write_text(blob, encoding="utf-8")
                result = subprocess.run(
                    command + [str(_FIXTURE), str(path)],
                    capture_output=True, text=True, check=False)
                self.assertEqual(3, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertNotIn("private-marker", result.stderr)
                self.assertNotIn("Traceback", result.stderr)


class SessionTest(unittest.TestCase):
    def test_managed_session_requires_no_native_finding(self):
        row = dict(_silent(1), scenario="managed")
        row["channels"] = [_observation("managed", "present"),
                           _observation("trace", "absent")]
        targets = _by_target(_only_group(row))
        self.assertEqual("1/1", targets["managed"]["detection"])
        self.assertEqual("0/1", targets["trace"]["false_positive_rate"])
        self.assertEqual({"managed", "trace"}, set(targets))

    def test_legacy_response_is_never_a_metric_or_an_attempt(self):
        row = _silent(1)
        old = copy.deepcopy(row)
        old["response"] = "completed"
        retired = _observation("response", "present")
        old["channels"].append(retired)
        expected = audit.summarize([row])
        self.assertNotIn("responses", expected["groups"][0])
        self.assertEqual(expected, audit.summarize([old, row]))
        self.assertEqual(expected, audit.summarize([old]))
        old["channels"] = [retired]
        self.assertEqual({"groups": []}, audit.summarize([old]))

    def test_proof_window_and_sampling_window_have_different_effects(self):
        row = dict(_silent(1), scenario="native")
        row["channels"] = [_observation(
            "trace", "present", observed="negative", read="target_mismatch",
            thread="worker", duration="brief")]
        second = copy.deepcopy(row)
        second["session"] = "S0002"
        second["channels"][0].update(match="outside_window")
        third = copy.deepcopy(row)
        third["session"] = "S0003"
        third["channels"][0].update(thread="main", duration="sustained",
                                     read="ok")
        group = _only_group(row, second, third)
        main, worker = group["channels"]
        self.assertEqual(("main", "sustained"),
                         (main["thread"], main["duration"]))
        self.assertEqual("0/1", main["detection"])
        self.assertEqual(("worker", "brief"),
                         (worker["thread"], worker["duration"]))
        self.assertEqual(_UNDEFINED_RATE, worker["detection"])
        self.assertEqual("0/1", worker["end_to_end"])
        self.assertEqual({"outside_window": 1}, worker["excluded"])
        self.assertEqual({"target_mismatch": 1}, worker["undecidable"])

    def test_dual_session_and_old_countercheck_cannot_replace_trace(self):
        row = dict(_scan(), scenario="dual")
        row["report"]["evidence"] = [
            dict(rule="selfguard.tracer_pid", risk="R204", grade="B", origin=1),
            dict(rule="selfguard.debugger_attached", risk="R204",
                 grade="B", origin=2),
            dict(rule="behavior.ptrace_residue", risk="R202",
                 grade="A", origin=3),
        ]
        row["channels"] = [
            _observation("managed", "present"),
            _observation("trace", "present", indices=[0]),
            _observation("countercheck", "present", read="stale", indices=[1]),
            _observation("parent_event", "present", read="invalid_event",
                         indices=[2]),
        ]
        group = _only_group(row)
        self.assertEqual(1, group["attempts"])
        targets = _by_target(group)
        for target in ("trace", "managed"):
            self.assertEqual("1/1", targets[target]["detection"])
        for target in ("countercheck", "parent_event"):
            self.assertEqual(_UNDEFINED_RATE, targets[target]["detection"])
            self.assertEqual("0/1", targets[target]["end_to_end"])


class CombinationTest(unittest.TestCase):
    def test_server_and_agent_with_unknown_managed_status(self):
        row = _scan()
        row["report"]["evidence"][1].update(rule="frida.dbus.port*", origin=2)
        row["channels"].extend([
            _observation("endpoint", "present", indices=[1]),
            _observation("trace", "absent"),
            _observation("managed", "unknown", proof="none"),
        ])
        group = _only_group(row, row)
        self.assertEqual(1, group["attempts"])
        self.assertEqual(0, group["shared_origins"])
        targets = _by_target(group)
        self.assertEqual(1, targets["endpoint"]["hits"])
        self.assertEqual(1, targets["agent"]["hits"])
        self.assertEqual("0/1", targets["trace"]["false_positive_rate"])
        self.assertEqual({"unconfirmed": 1}, targets["managed"]["excluded"])

    def test_device_presence_has_no_implicit_process_claim(self):
        for target, rule, proof in (
            ("file", "path.frida.*", "inventory"),
            ("endpoint", "frida.dbus.port*", "tool"),
        ):
            row = _scan()
            row["report"]["evidence"] = [
                dict(rule=rule, grade="B", risk="R203", origin=1)]
            row["channels"] = [
                _observation(target, "present", proof=proof, indices=[0]),
                _observation("agent", "absent"),
                _observation("gadget", "unknown"),
            ]
            targets = _by_target(_only_group(row))
            self.assertEqual(1, targets[target]["hits"])
            self.assertEqual("0/1", targets["agent"]["false_positive_rate"])
            self.assertEqual(0, targets["gadget"]["negatives"])
            self.assertEqual({"unconfirmed": 1}, targets["gadget"]["excluded"])

    def test_component_and_debugger_can_end_separately(self):
        for target in ("agent", "gadget"):
            active = _scan()
            active["report"]["evidence"] = [
                dict(rule=f"frida.maps.frida-{target}", grade="B",
                     risk="R203", origin=1)]
            active["channels"] = [
                _observation(target, "present", indices=[0]),
                _observation("managed", "present"),
                _observation("endpoint", "absent"),
            ]
            detached = dict(copy.deepcopy(active), phase="detached")
            detached["channels"][1] = _observation("managed", "absent")
            restart = dict(_silent(1), phase="restart")
            restart["channels"] = [_observation(target, "absent"),
                                   _observation("managed", "absent")]
            result = audit.summarize([restart, active, detached])
            phases = {g["phase"]: _by_target(g) for g in result["groups"]}
            self.assertEqual(1, phases["active"]["managed"]["hits"])
            self.assertEqual(1, phases["detached"][target]["hits"])
            self.assertEqual(1, phases["detached"]["managed"]["negatives"])
            self.assertEqual(1, phases["restart"][target]["negatives"])
            # Reverse order. The host is still present after the component has exited.
            detached = dict(copy.deepcopy(restart), phase="detached")
            detached["channels"][1] = _observation("managed", "present")
            targets = _by_target(_only_group(detached))
            self.assertEqual(1, targets["managed"]["hits"])
            self.assertEqual(1, targets[target]["negatives"])

    def test_known_legitimate_activity_does_not_establish_tool_identity(self):
        for scenario, target, rule, risk in (
            ("profiler", "trace", "selfguard.tracer_pid", "R204"),
            ("crash", "trace", "selfguard.tracer_pid", "R204"),
            ("jit", "rwx", "frida.rwx.anon_clusters", "R203"),
            ("library", "glib", "frida.glib_threads", "R203"),
            ("automation", "automation", "automation.instrumented", "R405"),
        ):
            row = dict(_scan(), scenario=scenario)
            row["report"]["evidence"] = [
                dict(rule=rule, grade="B", risk=risk, origin=1)]
            row["channels"] = [
                _observation(target, "present", indices=[0]),
                _observation("agent", "absent"),
                _observation("legitimate_activity", "present",
                             observed="unknown", expected="not_applicable",
                             read="not_planned"),
            ]
            targets = _by_target(_only_group(row))
            self.assertEqual("1/1", targets[target]["detection"])
            self.assertEqual("0/1", targets["agent"]["false_positive_rate"])
            control = targets["legitimate_activity"]
            self.assertEqual({"present": 1}, control["truth"])
            self.assertEqual(_UNDEFINED_RATE, control["detection"])
        service = dict(_silent(1), scenario="local_service")
        service["channels"] = [_observation("endpoint", "absent")]
        targets = _by_target(_only_group(service))
        self.assertEqual("0/1", targets["endpoint"]["false_positive_rate"])

    def test_busy_cold_and_partial_reads_are_not_clean_results(self):
        cold = dict(_silent(1), load="cold")
        cold["report"]["rows"][8] = "C9_INSTRUMENTATION:BLOCKED:TIMEOUT"
        busy = dict(_silent(2), load="busy")
        busy["channels"] = [
            _observation("endpoint", "present", observed="unknown",
                         read="timeout"),
            _observation("mapping", "absent", read="truncated"),
            _observation("thread", "absent", read="partial"),
            _observation("trace", "absent", read="unreadable"),
        ]
        groups = {g["load"]: g for g in audit.summarize([cold, busy])["groups"]}
        self.assertEqual({"timeout": 1}, groups["cold"]["invalid"])
        self.assertEqual("0/1", groups["cold"]["valid_report_rate"])
        self.assertEqual("1/1", groups["busy"]["valid_report_rate"])
        targets = _by_target(groups["busy"])
        self.assertEqual("0/1", targets["endpoint"]["end_to_end"])
        self.assertEqual({"timeout": 1}, targets["endpoint"]["undecidable"])
        for target in ("mapping", "thread", "trace"):
            self.assertEqual(0, targets[target]["decidable_negatives"])
            self.assertEqual(_UNDEFINED_RATE, targets[target]["false_positive_rate"])

    def test_code_change_and_component_activity_are_independent(self):
        row = _scan()
        row["report"]["evidence"] = [
            dict(rule="integrity.prologue.*", grade="A", risk="R201", origin=1)]
        row["channels"] = [
            _observation("code_change", "present", indices=[0]),
            _observation("agent", "unknown", proof="none"),
            _observation("gadget", "absent"),
            _observation("legitimate_activity", "present", proof="none",
                         expected="not_applicable", observed="unknown",
                         read="not_planned"),
        ]
        targets = _by_target(_only_group(row))
        self.assertEqual(1, targets["code_change"]["hits"])
        self.assertEqual(0, targets["agent"]["hits"])
        self.assertEqual(0, targets["gadget"]["false_positives"])
        self.assertEqual({"unknown": 1},
                         targets["legitimate_activity"]["truth"])


if __name__ == "__main__":
    unittest.main()
