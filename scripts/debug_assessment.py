"""Audit redacted debug observations offline for predeclared, owned application samples."""

from __future__ import annotations

import collections
import json
import pathlib
import re
import sys

import tp_certify as tp

# Only fixed labels are accepted. Variable endpoints, mappings and threads already use family labels.
_RULES = {
    "selfguard.tracer_pid": ("B", "R204"),
    "selfguard.debugger_attached": ("B", "R204"),
    "behavior.ptrace_residue": ("A", "R202"),
    "path.frida.*": ("B", "R203"),
    "frida.dbus.port*": ("B", "R203"),
    "frida.maps.frida-agent": ("B", "R203"),
    "frida.maps.frida-gadget": ("B", "R203"),
    "frida.maps.*": ("B", "R203"),
    "frida.thread.*": ("B", "R203"),
    "frida.rwx.anon_clusters": ("B", "R203"),
    "frida.external_mapping": ("B", "R203"),
    "frida.glib_threads": ("B", "R203"),
    "frida.maps.other": ("B", "R505"),
    "automation.instrumented": ("B", "R405"),
    "integrity.prologue.*": ("A", "R201"),
    "selfguard.repackaged_signature": ("A", "R205"),
    "selfguard.dex_crc": ("B", "R205"),
}
# The key includes scope. Files, endpoints and processes cannot corroborate other scopes.
_TARGETS = {
    "legitimate_activity": (),
    "managed": (),
    "response": (),  # Validate legacy redacted input and exclude it from the metrics.
    "trace": ("selfguard.tracer_pid",),
    "countercheck": ("selfguard.debugger_attached",),
    "parent_event": ("behavior.ptrace_residue",),
    "file": ("path.frida.*",),
    "endpoint": ("frida.dbus.port*",),
    "agent": ("frida.maps.frida-agent",),
    "gadget": ("frida.maps.frida-gadget",),
    "mapping": ("frida.maps.frida-agent", "frida.maps.frida-gadget",
                "frida.maps.*"),
    "thread": ("frida.thread.*",),
    "rwx": ("frida.rwx.anon_clusters",),
    "external": ("frida.external_mapping",),
    "glib": ("frida.glib_threads",),
    "automation": ("automation.instrumented",),
    "code_change": ("integrity.prologue.*",),
    "integrity": ("selfguard.repackaged_signature", "selfguard.dex_crc"),
}
_COLLECTORS = (
    "C1_PATH C2_MOUNT C3_PROPERTY C4_ENDPOINT C5_APP_FINGERPRINT "
    "C6_MEMORY_MAP C7_CODE_INTEGRITY C8_BEHAVIOR C9_INSTRUMENTATION "
    "C10_VIRTUAL_ENV C11_BEHAVIORAL C12_SCREEN_SHARE"
).split()
_GROUP = (
    "source variant device api abi method tier scenario phase load "
    "rules db tool_version"
).split()
_SCAN_ENUMS = {
    "source": "current archive replay",
    "variant": "debug signed_release unsigned_release isolated unknown",
    "device": "pixel8 redmi13c pixel4 emulator other unknown",
    "abi": "arm64-v8a armeabi-v7a x86 x86_64 unknown",
    "method": "ordinary instrumented",
    "tier": "L1 L2 L3",
    "scenario": (
        "clean managed native dual file server agent gadget preload mixed "
        "profiler crash jit local_service library automation restricted"
    ),
    "phase": "baseline active detached restart",
    "load": "cold warm busy unknown",
    "result": "finished timeout missing not_run unauthorized",
    "response": "unknown not_called called completed effective failed",
}
_CHANNEL_ENUMS = {
    "truth": "present absent unknown",
    "proof": "tool control inventory none synthetic",
    "match": "matched wrong_process outside_window unknown",
    "expected": "positive negative unknown not_applicable",
    "read": (
        "ok unknown unreadable partial truncated expired timeout blocked "
        "ambiguous target_mismatch invalid_event stale inconsistent "
        "not_planned unsupported"
    ),
    "observed": "positive negative unknown",
    "thread": "main worker any unknown",
    "duration": "brief sustained unknown",
}
_SCAN_FIELDS = set(_SCAN_ENUMS) | set(
    "schema apk test_apk api rules db tool_version session scan primary "
    "declared report channels".split()
)
_REPORT_FIELDS = set("valid state rows score conclusive evidence v2".split())


def _fields(data: object, keys: set[str], at: str) -> None:
    tp.require(isinstance(data, dict), at)
    missing = keys.difference(data)
    if missing:
        raise tp.InputError(f"{at}.{min(missing)}: missing field")
    tp.require(set(data) == keys, f"{at}: unknown field")


def _enums(data: dict, fields: dict[str, str], at: str) -> None:
    for name, options in fields.items():
        tp.require(data[name] in options.split(), f"{at}.{name}")


def _matches(value: object, pattern: str) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _positive(value: object) -> bool:
    return type(value) is int and value > 0


def _report(report: dict, at: str) -> None:
    _fields(report, _REPORT_FIELDS, at)
    for field in ("valid", "conclusive"):
        tp.require(type(report[field]) is bool, f"{at}.{field}")
    tp.require(type(report["score"]) is int and 0 <= report["score"] <= 100,
               f"{at}.score")
    tp.require(report["state"] in ("COMPLETE", "LIMITED", "INCOMPLETE"),
               f"{at}.state")
    rows = report["rows"]
    tp.require(isinstance(rows, list), f"{at}.rows")
    for i, row in enumerate(rows):
        tp.require(_matches(
            row, r"C[0-9]{1,2}_[A-Z_]+:(OK|DEGRADED|BLOCKED|INVALID|MISSING)"
            r":(NONE|PLATFORM_LIMIT|TIMEOUT|BLOCKED|INVALID|MISSING|DEGRADED)"
        ), f"{at}.rows[{i}]")
    lines = report["v2"]
    tp.require(isinstance(lines, list) and
               all(isinstance(line, str) for line in lines), f"{at}.v2")
    tp.require(isinstance(report["evidence"], list), f"{at}.evidence")
    for i, item in enumerate(report["evidence"]):
        field = f"{at}.evidence[{i}]"
        _fields(item, {"rule", "grade", "risk", "origin"}, field)
        tp.require(item["rule"] in (*_RULES, "other"), f"{field}.rule")
        tp.require(item["grade"] in ("A", "B", "C"), f"{field}.grade")
        tp.require(_matches(item["risk"], r"R[0-9]{3}|other"),
                   f"{field}.risk")
        tp.require(item["origin"] is None or _positive(item["origin"]),
                   f"{field}.origin")


def _channel(item: dict, evidence: list[dict], at: str) -> None:
    _fields(item, set(_CHANNEL_ENUMS) | {"target", "indices"}, at)
    _enums(item, _CHANNEL_ENUMS, at)
    target = item["target"]
    tp.require(isinstance(target, str) and target in _TARGETS, f"{at}.target")
    refs = item["indices"]
    tp.require(isinstance(refs, list) and all(
        type(i) is int and 0 <= i < len(evidence) for i in refs
    ) and len(set(refs)) == len(refs), f"{at}.indices")
    if item["expected"] == "not_applicable":
        tp.require(item["read"] in ("not_planned", "unsupported"),
                   f"{at}.read")
    if target == "legitimate_activity":
        # Legitimate use is an independent control. The product cannot infer intent.
        tp.require(item["expected"] == "not_applicable"
                   and item["observed"] == "unknown", f"{at}.expected")
    if not _TARGETS[target]:
        tp.require(not refs, f"{at}.indices")
    elif item["observed"] == "positive":
        tp.require(bool(refs), f"{at}.indices")
    else:
        # Keep reported positives. The read field separately records unreliable evidence.
        tp.require(not refs and not any(
            e["rule"] in _TARGETS[target] for e in evidence
        ), f"{at}.observed")


def _validate(row: dict, at: str) -> None:
    _fields(row, _SCAN_FIELDS, at)
    _enums(row, _SCAN_ENUMS, at)
    tp.require(type(row["schema"]) is int and row["schema"] == 1,
               f"{at}.schema")
    for name in ("apk", "test_apk"):
        digest = row[name]
        tp.require(digest is None or _matches(digest, r"[0-9a-f]{64}"),
                   f"{at}.{name}")
    for name in ("rules", "db", "api"):
        tp.require(row[name] is None or _positive(row[name]), f"{at}.{name}")
    if row["api"] is not None:
        tp.require(24 <= row["api"] < 1000, f"{at}.api")
    version = row["tool_version"]
    tp.require(version is None or _matches(
        version, r"[0-9]{1,6}(\.[0-9]{1,6}){0,3}"),
               f"{at}.tool_version")
    tp.require(_matches(row["session"], r"S[0-9]{4,8}"), f"{at}.session")
    for name in ("scan", "primary"):
        tp.require(_positive(row[name]), f"{at}.{name}")
    tp.require(type(row["declared"]) is bool, f"{at}.declared")
    report = row["report"]
    if report is not None:
        _report(report, f"{at}.report")
        tp.require(row["result"] == "finished", f"{at}.result")
        if row["method"] == "ordinary":
            tp.require(not report["v2"], f"{at}.report.v2")
    tp.require(isinstance(row["channels"], list) and row["channels"],
               f"{at}.channels")
    evidence = report["evidence"] if report else []
    for i, channel in enumerate(row["channels"]):
        _channel(channel, evidence, f"{at}.channels[{i}]")
        tp.require(row["source"] == "replay" or channel["proof"] != "synthetic",
                   f"{at}.channels[{i}].proof")


def _v2_matches(row: dict) -> bool:
    # Compare only redacted v2 rows per validate_scan.awk, independently of app report v3.
    report = row["report"]
    run = f'{row["session"]}-{row["phase"]}-{row["scan"]}'
    evidence = report["evidence"]
    hits = ";".join(f'{e["rule"]}({e["grade"]})' for e in evidence)
    expected = (
        f'SCAN-REPORT v=2 run={run} tier=L2 state={report["state"]} '
        f'valid=true rows={",".join(report["rows"])} score={report["score"]} '
        f'conclusive={str(report["conclusive"]).lower()} '
        f'findings={len(evidence)} {hits} END={run}'
    )
    return report["v2"] == [expected]


def scan_issue(row: dict) -> str | None:
    """Return primary scan exclusions. A valid report alone cannot establish channel availability."""
    if not row["declared"]:
        return "undeclared"
    if row["scan"] != row["primary"]:
        return "repeat"
    if row["tier"] != "L2":
        return "out_of_scope"
    if row["result"] != "finished":
        return row["result"]
    report = row["report"]
    if report is None:
        return "missing"
    if not report["valid"]:
        return "invalid_plan"
    rows = report["rows"]
    if any(item.endswith(":TIMEOUT") for item in rows):
        return "timeout"
    ids = [item.split(":")[0] for item in rows]
    if sorted(ids) != sorted(_COLLECTORS):
        return "wrong_collectors"
    limited = False
    for item in rows:
        if item in ("C1_PATH:DEGRADED:PLATFORM_LIMIT",
                    "C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT"):
            limited = True
        elif not item.endswith(":OK:NONE"):
            return "incomplete"
    if report["state"] != ("LIMITED" if limited else "COMPLETE"):
        return "inconsistent_coverage"
    if row["method"] == "instrumented" and not _v2_matches(row):
        return "invalid_v2"
    return None


def _proof_issue(channel: dict) -> str | None:
    if channel["match"] == "unknown":
        return "unknown_match"
    if channel["match"] != "matched":
        return channel["match"]
    if (channel["truth"] == "unknown"
            or channel["proof"] in ("none", "synthetic")):
        return "unconfirmed"
    if channel["proof"] == "inventory" and channel["target"] != "file":
        return "scope_mismatch"
    return None


def channel_issue(channel: dict) -> str | None:
    """Exclude unknown truth and inapplicable channels. Assess readability during aggregation."""
    if channel["expected"] == "not_applicable":
        return "not_applicable"
    reason = _proof_issue(channel)
    if reason:
        return reason
    if channel["expected"] == "unknown":
        return "missing_expectation"
    if (channel["truth"] == "present") != (channel["expected"] == "positive"):
        return "expectation_conflict"
    return None


def merge(records: list[dict]) -> list[dict]:
    """Validate and merge channels from one scan. Reject the entire batch on conflicts.

    Raises:
        tp.InputError: Invalid field type, primary declaration or conflicting facts for one identity.
    """
    sessions = {}
    scans = {}
    for index, row in enumerate(records):
        at = f"records[{index}]"
        if isinstance(row, dict) and "response" not in row:
            row = dict(row, response="unknown")
        _validate(row, at)
        if all(c["target"] == "response" for c in row["channels"]):
            continue
        session = (row["source"], row["apk"], row["test_apk"],
                   row["session"], row["phase"])
        plan = (row["primary"], row["declared"])
        tp.require(sessions.setdefault(session, plan) == plan,
                   f"{at}.primary: conflicting primary scans")
        key = (*session, row["scan"])
        facts = {k: v for k, v in row.items()
                 if k not in ("channels", "response")}
        stored, channels = scans.setdefault(key, (facts, {}))
        tp.require(stored == facts, f"{at}.report: conflicting facts for one scan")
        for i, observation in enumerate(row["channels"]):
            target = observation["target"]
            if target == "response":
                continue
            item = dict(observation, indices=sorted(observation["indices"]))
            tp.require(channels.setdefault(target, item) == item,
                       f"{at}.channels[{i}]: conflicting channel")
    return [
        dict(facts, channels=[items[k] for k in sorted(items)])
        for _, (facts, items) in sorted(scans.items(), key=lambda s: str(s[0]))
    ]


def _unique_fields(pairs: list[tuple[str, object]]) -> dict:
    data = dict(pairs)
    tp.require(len(pairs) == len(data), "duplicate JSON key")
    return data


def load_records(path: pathlib.Path) -> list[dict]:
    """Read a redacted JSON array without exposing data or private paths in errors.

    Raises:
        tp.InputError: Unreadable file, invalid format or duplicate key.
    """
    try:
        records = json.loads(path.read_text(encoding="utf-8"),
                             object_pairs_hook=_unique_fields)
    except tp.InputError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise tp.InputError("cannot read JSON data") from exc
    tp.require(isinstance(records, list), "expected a JSON array")
    return records


def _ratio(count: int, total: int) -> str:
    # Preserve the established JSON sentinel for an empty denominator.
    return f"{count}/{total}" if total else "\u4e0d\u53ef\u8ba1\u7b97"


def _exclusion(row: dict, issue: str | None) -> str | None:
    if issue in ("repeat", "undeclared", "out_of_scope", "not_run",
                 "unauthorized"):
        return issue
    if row["source"] == "replay":
        return "replay"
    if row["variant"] == "unsigned_release":
        return "unsigned_release"
    if (row["apk"] is None or row["variant"] == "unknown"
            or (row["method"] == "instrumented" and not row["test_apk"])):
        return "unverified_build"
    if (row["device"] == "unknown" or row["abi"] == "unknown"
            or None in (row["api"], row["rules"], row["db"])):
        return "unverified_context"
    return None


def _coverage(report: dict) -> str:
    limits = tuple(sorted(r.split("_")[0] for r in report["rows"]
                          if r.endswith(":PLATFORM_LIMIT")))
    return next(k for k, v in tp.LIMITED_CHANNELS.items() if v == limits)


def _attributed(row: dict, channel: dict) -> bool:
    target = channel["target"]
    if target == "managed":
        return True
    for i in channel["indices"]:
        evidence = row["report"]["evidence"][i]
        rule = evidence["rule"]
        if (rule not in _TARGETS[target]
                or _RULES[rule] != (evidence["grade"], evidence["risk"])):
            return False
    return True


def _channel_stats(cases: list[tuple[dict, dict, str | None]]) -> dict:
    # Evaluate channels separately. Check readability only for valid reports with known truth.
    counts = dict.fromkeys((
        "positives", "decidable_positives", "hits", "misses",
        "wrong_attribution", "negatives", "decidable_negatives",
        "false_positives",
    ), 0)
    excluded = collections.Counter()
    unknown = collections.Counter()
    false_sources = collections.Counter()
    truth = collections.Counter()
    for row, channel, reason in cases:
        if not reason:
            state = "unknown" if _proof_issue(channel) else channel["truth"]
            truth[state] += 1
        reason = reason or channel_issue(channel)
        if reason:
            excluded[reason] += 1
            continue
        present = channel["truth"] == "present"
        counts["positives" if present else "negatives"] += 1
        reported = channel["observed"] == "positive"
        if not present and reported:
            # Keep positives even on unreliable evidence. Count each named finding once per scan.
            counts["false_positives"] += 1
            counts["decidable_negatives"] += 1
            evidence = row["report"]["evidence"]
            rules = {evidence[i]["rule"] for i in channel["indices"]}
            false_sources.update(rules or {channel["target"]})
            continue
        hit = reported and _attributed(row, channel)
        if reported and not hit:
            counts["wrong_attribution"] += 1
        if channel["read"] != "ok":
            unknown[channel["read"]] += 1
        elif channel["observed"] == "unknown":
            unknown["no_observation"] += 1
        elif not present:
            counts["decidable_negatives"] += 1
        else:
            counts["decidable_positives"] += 1
            counts["hits" if hit else "misses"] += 1
    return {
        **counts,
        "truth": truth,
        "excluded": excluded,
        "undecidable": unknown,
        "false_sources": false_sources,
        "detection": _ratio(counts["hits"], counts["decidable_positives"]),
        "end_to_end": _ratio(counts["hits"], counts["positives"]),
        "false_positive_rate": _ratio(
            counts["false_positives"], counts["decidable_negatives"]),
    }


def _group_stats(rows: list[dict]) -> dict:
    attempts = 0
    valid = 0
    excluded = collections.Counter()
    invalid = collections.Counter()
    coverage = collections.Counter()
    channels = collections.defaultdict(list)
    shared_origins = 0
    for row in rows:
        issue = scan_issue(row)
        skip = _exclusion(row, issue)
        if skip:
            excluded[skip] += 1
        else:
            attempts += 1
            if issue:
                invalid[issue] += 1
            else:
                valid += 1
                coverage[_coverage(row["report"])] += 1
        if row["report"] and row["scan"] == row["primary"]:
            origins = collections.Counter(
                e["origin"] for e in row["report"]["evidence"]
                if e["origin"] is not None)
            shared_origins += sum(n > 1 for n in origins.values())
        for observation in row["channels"]:
            key = (observation["target"], observation["thread"],
                   observation["duration"])
            channels[key].append((row, observation, skip or issue))
    return {
        "attempts": attempts,
        "valid_reports": valid,
        "valid_report_rate": _ratio(valid, attempts),
        "invalid": invalid,
        "excluded": excluded,
        "coverage": coverage,
        "shared_origins": shared_origins,
        "channels": [
            dict(target=key[0], thread=key[1], duration=key[2],
                 **_channel_stats(cases))
            for key, cases in sorted(channels.items())
        ],
    }


def summarize(records: list[dict]) -> dict:
    """Group by build, scenario and channel. Return only controlled labels and statistics.

    Raises:
        tp.InputError: Invalid records or contradictory facts for one identity.
    """
    groups = collections.defaultdict(list)
    for row in merge(records):
        key = tuple(row[k] for k in ("apk", "test_apk", *_GROUP))
        groups[key].append(row)
    results = []
    builds = {}
    for key in sorted(groups, key=str):
        build = builds.setdefault(key[:2], len(builds) + 1)
        context = dict(zip(_GROUP, key[2:]))
        results.append({"build": build, **context, **_group_stats(groups[key])})
    return {"groups": results}


def main(args: list[str]) -> int:
    """Validate all local files together. Reject with exit code 3 and no statistics."""
    try:
        tp.require(args, "provide redacted JSON array files")
        records = []
        for path in args:
            records.extend(load_records(pathlib.Path(path)))
        result = summarize(records)
    except tp.InputError as exc:
        print(f"input error {exc}", file=sys.stderr)
        return 3
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
