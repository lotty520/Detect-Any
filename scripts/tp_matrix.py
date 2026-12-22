"""Replay redacted L2 evidence and render the true-positive matrix offline."""

from __future__ import annotations

import collections
import datetime
import pathlib
import re
import sys

import tp_certify as tp
from tp_certify import require

FIELDS = set("""
    schema plan run date source method model api abi apk testApk policy rules db
    coverage score conclusive count exit checks hits cases combination
""".split())
VERSION = r"v?[0-9]{1,12}(?:\.[0-9]{1,8}){0,4}(?:-(?:r|rc|beta)?[0-9]{1,8})?"
CASE_IDS = {f"{key}.{layer}" for key in tp.TARGETS for layer in tp.LAYERS}
HIT, MISS, PENDING, INVALID, NA = "Hit", "Miss", "Pending", "Invalid", "N/A"

# The English translation changed descriptive fields in the v1 plan.
# Accept its predecessor only while the entire translated plan still matches.
_ENGLISH_V1 = "bd0b5d3fe3d370758c65526a6086aefd6c4abde4c1b8c5d76fa83ae08e1ddd1b"
_ORIGINAL_V1 = "de8d5339f4dc66a5dd41ad849606376df489afa98d82c538236c4235ad3219a6"


def _matches(value: object, pattern: str) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(pattern, value))


def _date(value: object) -> None:
    require(_matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}"), "Invalid date format")
    try:
        datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise tp.InputError("Invalid date") from exc


def _facts(fact: dict, combo: bool) -> None:
    versions = ("susfs", "shamiko") if combo else ("version",)
    fields = {"id", "full"} if combo else {"enabled", "available"}
    require(isinstance(fact, dict) and set(fact) == {*fields, *versions, "proof"},
            "Invalid independent evidence fields")
    for key in versions:
        require(fact[key] is None or _matches(fact[key], VERSION), "Invalid target version")
    require(fact["proof"] is None or _matches(fact["proof"], r"E-[0-9]{3,8}"),
            "Invalid independent evidence reference")
    for key in fields - {"id"}:
        require(fact[key] is None or type(fact[key]) is bool, "Invalid confirmation status")


def _observation(row: dict, allowed: set[str]) -> None:
    hits = row["hits"]
    require(isinstance(hits, list) and all(isinstance(h, str) and h in allowed
            for h in hits) and hits == sorted(set(hits)), "Invalid hit list")
    valid = row["coverage"] != "INVALID"
    score, verdict, count = row["score"], row["conclusive"], row["count"]
    if valid:
        require(type(score) is int and 0 <= score <= 100 and type(verdict) is bool
                and type(count) is int and count >= len(hits), "Invalid observation")
    else:
        require(not hits and score is verdict is count is None, "Invalid sample contains observations")
    gate = row["checks"]
    code = 2
    if gate is not None:
        require(isinstance(gate, dict) and set(gate) == {
            "items", "minScore", "mustConclusive"}, "Invalid device profile fields")
        tp.validate_gate(gate)
        items = gate["items"]
        require(isinstance(items, dict) and items, "Missing device checks")
        for label, result in items.items():
            require(label in allowed or _matches(label, r"#[1-9][0-9]*\([ABC]\)"),
                    "Unredacted required finding")
            if valid:
                require(type(result) is bool and
                        (label not in allowed or result == (label in hits)),
                        "Required findings disagree with hits")
            else:
                require(result is None, "Invalid sample contains check results")
        if valid:
            require(count >= len(hits) + sum(v for k, v in items.items()
                                             if k not in allowed), "Inconsistent hit count")
            code = int(not (all(items.values()) and tp.captured(gate, score, verdict)))
    require(type(row["exit"]) is int and row["exit"] == (code if valid else 3),
            "Inconsistent certification exit code")


def _validate(row: dict, data: dict) -> None:
    schema = row.get("schema")
    current = tp.fingerprint(data)
    expected = (current, _ORIGINAL_V1) if current == _ENGLISH_V1 else (current,)
    require(type(schema) is int and schema in (1, 2)
            and set(row) == (FIELDS | {"apatchDiagnostic"} if schema == 2 else FIELDS)
            and row["plan"] in expected, "Unexpected sample fields, version or plan")
    require(_matches(row["run"], r"[0-9a-f]{32}") and all(
        _matches(row[k], r"[0-9a-f]{64}") for k in ("apk", "testApk")), "Invalid run or build")
    _date(row["date"])
    if row["policy"] is not None:
        _date(row["policy"])
    require(all(row[k] is None or (type(row[k]) is int and row[k] > 0)
                for k in ("rules", "db")), "Invalid rule or database version")
    require(row["source"] in ("device", "history", "synthetic", "negative")
            and row["method"] == "instrumented-L2-v2"
            and isinstance(row["coverage"], str)
            and (row["coverage"] in tp.LIMITED_CHANNELS or row["coverage"] == "INVALID"),
            "Invalid source, method or coverage")
    require(_matches(row["model"], r"[A-Za-z0-9 _+()-]{1,64}")
            and row["model"].strip() and type(row["api"]) is int
            and 24 <= row["api"] <= 999
            and row["abi"] in ("arm64-v8a", "armeabi-v7a", "x86", "x86_64"),
            "Invalid device fields")
    _observation(row, tp.public_items(data))
    if schema == 2:
        tp.validate_diagnostic(row["apatchDiagnostic"], row["exit"] == 3, row["hits"])
    combo = row["combination"]
    if combo is not None:
        _facts(combo, True)
        require(combo["id"] == data["combination"]["id"], "Combination mismatch")
    require(isinstance(row["cases"], dict) and row["cases"].keys() <= CASE_IDS,
            "Unknown case")
    for name, fact in row["cases"].items():
        _facts(fact, False)
        target = name.split(".")[0]
        if combo and target in ("shamiko", "susfs") and combo[target] and fact["version"]:
            require(combo[target] == fact["version"], "Combination version conflict")


def _merge(records: list[dict], data: dict) -> list[dict]:
    runs = {}
    for row in records:
        _validate(row, data)
        base = dict(row, cases={})
        stored = runs.setdefault(row["run"], base)
        require(dict(stored, cases={}) == base, "Run conflict")
        for name, fact in row["cases"].items():
            require(stored["cases"].setdefault(name, fact) == fact, "Case conflict")
    return [runs[key] for key in sorted(runs)]


def _combo_ready(row: dict) -> bool:
    combo = row["combination"]
    return bool(combo and all(combo.values()))


def _classify(row: dict, case: dict, layer: str, fact: dict,
              diag: dict | None) -> tuple[str, str]:
    if row["coverage"] == "INVALID":
        return INVALID, "Invalid run"
    if "na" in case:
        return NA, case["reference"]
    if row["api"] > case.get("maxApi", 999):
        return NA, f"API > {case['maxApi']}"
    if "pending" in case:
        return PENDING, case["pending"]
    for channel in tp.LIMITED_CHANNELS[row["coverage"]]:
        if channel in case["channels"]:
            return INVALID, f"{channel} PLATFORM_LIMIT"
    if fact["available"] is False:
        return INVALID, "Channel unavailable"
    if diag:
        if diag["outcome"] in ("NOT_RUN", "UNSUPPORTED"):
            return INVALID, diag["reason"]
        if diag["outcome"] == "UNKNOWN":
            return PENDING, "No trusted diagnostic"
        if diag["context"] == "unknown" or not diag["channelProof"]:
            return PENDING, "Missing context or channel proof"
    if not all((row["db"], row["rules"], row["policy"])):
        return PENDING, "Unverified policy, rules or database version"
    if not fact["version"] or not fact["proof"]:
        return PENDING, "Unverified target version or presence"
    if fact["available"] is None:
        return PENDING, "Channel unverified"
    if layer != "install" and not fact["enabled"]:
        return PENDING, "Runtime state unverified"
    if layer == "hidden" and not _combo_ready(row):
        return PENDING, "Combination unverified"
    missing = sorted(set(case["expect"]) - set(row["hits"]))
    return (MISS, "missing " + ", ".join(missing)) if missing else (HIT, "All requirements met")


def _rate(values: list[bool], threshold: bool = False) -> str:
    if not values:
        return "unavailable"
    n, total = sum(values), len(values)
    result = f"{n}/{total} ({100*n/total:g}%)"
    if threshold:
        result += " ≥85%" if n * 100 >= total * 85 else " <85%"
    return result


def _group_key(row: dict) -> str:
    fields = ("apk", "testApk", "policy", "rules", "db", "model", "api",
              "abi", "coverage", "method")
    key = {k: row[k] for k in fields}
    gate = row["checks"]
    if gate:
        key["profile"] = dict(gate, items=sorted(gate["items"]))
    if row["combination"]:
        key["combination"] = {k: v for k, v in row["combination"].items()
                              if k != "proof"}
    # Missing versions cannot establish equivalence across runs.
    if not all((row["policy"], row["rules"], row["db"])):
        key["unverified"] = row["run"]
    return tp.fingerprint(key)


def _group(rows: list[dict], data: dict, cells: dict) -> list[str]:
    device, details = [], []
    running = set()
    cases = collections.defaultdict(list)
    combos = collections.defaultdict(list)
    targets = collections.defaultdict(set)
    detected = collections.defaultdict(set)
    for row in rows:
        gate = row["checks"]
        missing = []
        if gate:
            missing = sorted(k for k, value in gate["items"].items() if value is False)
        if row["exit"] in (0, 1):
            device.append(row["exit"] == 0)
        details.append(f"- {row['run']} · {row['date']} · score={row['score']} "
                       f"conclusive={row['conclusive']} exit={row['exit']}"
                       + (" · missing " + ", ".join(missing) if missing else ""))
        diag = row.get("apatchDiagnostic")
        if diag:
            details.append(f"  - APatch · {diag['context']} · {diag['processAbi']} · "
                           f"{diag['outcome']} · {diag['reason']} · errno={diag['errno']} · "
                           f"channel {diag['channelProof'] or 'No reference'}")
        else:
            details.append("  - APatch diagnostic unknown (schema 1)")
        combo = row["combination"]
        config = ""
        if combo:
            config = f"susfs {combo['susfs']} + Shamiko {combo['shamiko']}"
            ready = _combo_ready(row) and all((row["policy"], row["rules"], row["db"]))
            status = INVALID if row["exit"] == 3 else PENDING
            if ready and row["exit"] != 3:
                ok = tp.captured(data["combination"], row["score"], row["conclusive"])
                combos[config].append(ok)
                status = "Detected" if ok else "Missed"
            details.append(f"  - {config} · {combo['proof']} · {status}")
        for name, fact in sorted(row["cases"].items()):
            target, layer = name.split(".")
            case = data["targets"][target][layer]
            runtime = name == "apatch.runtime"
            status, why = _classify(row, case, layer, fact, diag if runtime else None)
            cells[name].add(status)
            scene = f"hidden {config}" if layer == "hidden" and combo else layer
            if runtime and diag:
                scene = f"runtime {diag['context']} {diag['processAbi']}"
            key = (scene, name, fact["version"] or "?")
            cases[key].append(status)
            if status in (HIT, MISS):
                targets[scene].add(target)
            if status == HIT:
                detected[scene].add(target)
            proof = fact["proof"] or "No reference"
            if layer == "runtime" and fact["version"] and fact["proof"] and fact["enabled"]:
                running.add(target)
                proof += " · Runtime confirmed"
            details.append(f"  - {name} · {key[2]} · {proof} "
                           f"· {status} · {why}")
    lines = [f"Device pass rate {_rate(device)}"]
    if running:
        names = ", ".join(name for key, name in tp.TARGETS.items() if key in running)
        lines.append(f"Independently confirmed running {len(running)} ({names})")
    if not combos:
        lines.append("Combination detection unavailable")
    for config, values in sorted(combos.items()):
        lines.append(f"{config} Combination detection {_rate(values, True)}")
    for scene in sorted({k[0] for k in cases} or {"No cases"}):
        lines.append(f"{scene} Coverage {len(targets[scene])}/13, "
                     f"targets hit {len(detected[scene])}/13")
    if not cases:
        lines.append("Target hit rate unavailable")
    for (scene, name, version), states in sorted(cases.items()):
        valid = [s == HIT for s in states if s in (HIT, MISS)]
        lines.append(f"{scene} · {name} · {version} hit rate {_rate(valid)}, "
                     f"Invalid {states.count(INVALID)}, Pending {states.count(PENDING)}, "
                     f"N/A {states.count(NA)}")
    return ["- " + line for line in lines] + [""] + details


def render(records: list[dict]) -> str:
    """Validate the entire batch before emitting deterministic Markdown."""
    data = tp.plan()
    groups = collections.defaultdict(list)
    cells = collections.defaultdict(set)
    details = []
    for row in _merge(records, data):
        if row["source"] != "device":
            details.append(f"- {row['run']} · {row['source']} · excluded from measurements")
            continue
        groups[_group_key(row)].append(row)
    if not groups:
        details.append("Device pass rate, target hit rate and combination detection unavailable. Coverage 0/13")
    for key, rows in sorted(groups.items()):
        row = rows[0]
        details.extend(["", f"### {key[:12]} · {row['coverage']} · "
                        f"policy {row['policy']} · rules {row['rules']} · database {row['db']}", ""])
        details.extend(_group(rows, data, cells))
    lines = ["| Target | Installation | Runtime | Hiding combination |", "|---|---|---|---|"]
    for target, name in tp.TARGETS.items():
        values = [" / ".join(sorted(cells[f"{target}.{layer}"])) or PENDING
                  for layer in tp.LAYERS]
        lines.append("| " + " | ".join([name, *values]) + " |")
    return "\n".join(lines + [""] + details)


def main(args: list[str]) -> int:
    """Accept only local JSON files and fail closed on unsafe input."""
    try:
        print(render([tp.load(pathlib.Path(arg)) for arg in args]))
        return 0
    except tp.InputError as exc:
        print(f"ENV-ERROR: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
