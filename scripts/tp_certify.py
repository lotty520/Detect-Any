"""Validate TP profiles and evaluate one verified L2 scan offline."""

from __future__ import annotations

import datetime
import hashlib
import json
import pathlib
import re
import sys
import uuid

HIT = re.compile(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\([ABC]\)")
PROFILE_DIR = pathlib.Path(__file__).with_name("tp-profiles")
LIMITED_CHANNELS = {
    "COMPLETE": (),
    "C1_PLATFORM_LIMIT": ("C1",),
    "C4_PLATFORM_LIMIT": ("C4",),
    "C1_C4_PLATFORM_LIMIT": ("C1", "C4"),
}


class InputError(ValueError):
    """Safe diagnostic that never embeds untrusted input."""


def require(condition: object, reason: str) -> None:
    """Reject malformed inputs without reflecting private fields."""
    if not condition:
        raise InputError(reason)


def _unique(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate key in JSON")
        result[key] = value
    return result


def _invalid_number(_: str) -> None:
    raise InputError("Invalid JSON number")


def load(path: pathlib.Path) -> dict:
    """Read a strict JSON object, including duplicate checks at every depth."""
    try:
        obj = json.loads(path.read_text(encoding="utf-8"),
                         object_pairs_hook=_unique,
                         parse_constant=_invalid_number)
    except InputError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise InputError("Unreadable file or invalid JSON") from exc
    require(isinstance(obj, dict), "Expected a JSON object")
    return obj


def validate_hits(items: list) -> None:
    """Reject malformed, duplicate and conflicting expectations."""
    require(isinstance(items, list) and items, "mustHit must be a nonempty array")
    ids = set()
    for item in items:
        require(isinstance(item, str) and HIT.fullmatch(item),
                "mustHit requires a full ID and grade")
        require(item[:-3] not in ids, "Duplicate mustHit ID or conflicting grade")
        ids.add(item[:-3])


def validate_gate(gate: dict) -> None:
    """Validate the minimum score and verdict policy without coercion."""
    score = gate.get("minScore")
    require(type(score) is int and 0 <= score <= 100, "Invalid minScore")
    require(type(gate.get("mustConclusive")) is bool, "Invalid mustConclusive")


def _profile(path: pathlib.Path, model: str | None = None,
             serial: str | None = None) -> dict:
    obj = load(path)
    name = obj.get("model")
    require(isinstance(name, str) and name.strip(), "Missing model")
    require(model is None or model == name, "Model mismatch")
    if "serial" in obj:
        value = obj["serial"]
        require(isinstance(value, str) and value.strip(), "Invalid serial")
        require(serial is None or serial == value, "Serial mismatch")
    validate_hits(obj.get("mustHit"))
    validate_gate(obj)
    return {key: obj[key] for key in ("mustHit", "minScore", "mustConclusive")}


def _lookup(serial: str, model: str) -> dict | None:
    for key in (serial, model, model.lower()):
        require("/" not in key and key.strip(), "Invalid device identity")
        candidate = PROFILE_DIR / (key + ".json")
        if candidate.exists():
            return _profile(candidate, model, serial)
    return None


def captured(gate: dict, score: int, verdict: bool) -> bool:
    """Evaluate only the score and verdict, independently of target hits."""
    return score >= gate["minScore"] and (verdict or not gate["mustConclusive"])


def evaluate(gate: dict | None, hits: set[str], score: int, verdict: bool) -> int:
    """Return the device exit code for a valid sample."""
    if gate is None:
        return 2
    return int(not (set(gate["mustHit"]) <= hits
                    and captured(gate, score, verdict)))


TARGETS = {
    "magisk": "Magisk", "ksu": "KernelSU", "ksunext": "KernelSU-Next",
    "sukisu": "SukiSU-Ultra", "apatch": "APatch", "zygisknext": "ZygiskNext",
    "rezygisk": "ReZygisk", "lsposed": "LSPosed", "lspatch": "LSPatch",
    "trickystore": "TrickyStore", "susfs": "susfs", "shamiko": "Shamiko",
    "pif": "PIF fork",
}
LAYERS = ("install", "runtime", "hidden")
PLAN = pathlib.Path(__file__).with_name("tp_plan.json")


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _case(case: dict, hidden: bool, combo: str) -> None:
    require(isinstance(case, dict), "Invalid case format")
    keys = set(case)
    if hidden:
        require(case.get("combo") == combo, "Missing combination")
        keys.remove("combo")
    if keys == {"pending"}:
        require(_text(case["pending"]), "Pending cases require a reason")
        return
    if keys == {"na", "reference"}:
        require(_text(case["na"]) and _text(case["reference"]), "Missing justification for inapplicable case")
        return
    require(keys - {"maxApi"} == {"channels", "expect"}, "Invalid case fields")
    validate_hits(case["expect"])
    channels = case["channels"]
    require(isinstance(channels, list) and channels and all(
        isinstance(c, str) and re.fullmatch(r"C(?:[1-9]|1[0-2])", c)
        for c in channels), "Invalid channel")
    require(len(set(channels)) == len(channels), "Duplicate channel")
    if "maxApi" in case:
        require(type(case["maxApi"]) is int and case["maxApi"] >= 24,
                "Invalid API limit")


def plan(path: pathlib.Path = PLAN) -> dict:
    """Validate all 39 cells. Target key plus layer is the stable case ID."""
    data = load(path)
    require(set(data) == {"version", "combination", "targets"}
            and type(data["version"]) is int and data["version"] == 1,
            "Invalid plan version or fields")
    combo = data["combination"]
    require(isinstance(combo, dict)
            and set(combo) == {"id", "minScore", "mustConclusive"}
            and combo["id"] == "susfs-shamiko", "Invalid combination")
    validate_gate(combo)
    rows = data["targets"]
    require(isinstance(rows, dict) and rows.keys() == TARGETS.keys(),
            "Missing or extra targets")
    for key, row in rows.items():
        require(isinstance(row, dict)
                and set(row) == {"name", "baseline", "history", *LAYERS}
                and row["name"] == TARGETS[key] and _text(row["baseline"])
                and _text(row["history"]), "Invalid target name, baseline, history or layer")
        for layer in LAYERS:
            _case(row[layer], layer == "hidden", combo["id"])
    return data


def public_items(data: dict) -> set[str]:
    """Only plan entries and the static Pixel 8 anchors may leave the host."""
    result = {"prop.verified_boot_lie(A)", "prop.zygisk_denylists(B)",
              "app.hma(C)"}
    for row in data["targets"].values():
        for layer in LAYERS:
            result.update(row[layer].get("expect", []))
    return result


def fingerprint(data: dict) -> str:
    """Bind the record to the expectations in effect at capture time."""
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


APATCH_HIT = "behavior.apatch_supercall(B)"
DIAG_REASONS = {
    "MATCH": ("NONE",),
    "NO_MATCH": ("NATIVE_ERROR", "OTHER_RETURN"),
    "UNSUPPORTED": ("ABI",),
    "NOT_RUN": ("CONFIG", "GATED"),
    "UNKNOWN": ("NO_RESULT", "MISSING", "INVALID", "SCAN_INVALID"),
}


def validate_diagnostic(diag: dict, invalid: bool, hits: list[str]) -> None:
    """Validate the diagnostic against the same scan without trusting free text."""
    require(isinstance(diag, dict) and set(diag) == {
        "processAbi", "outcome", "reason", "errno", "context", "channelProof"
    }, "Invalid diagnostic fields")
    abi, status, reason = diag["processAbi"], diag["outcome"], diag["reason"]
    require(isinstance(status, str) and status in DIAG_REASONS
            and reason in DIAG_REASONS[status], "Invalid diagnostic status")
    require(diag["context"] in ("ordinary", "authorized-control", "unknown"),
            "Invalid diagnostic context")
    proof = diag["channelProof"]
    require(proof is None or isinstance(proof, str) and re.fullmatch(r"E-[0-9]{3,8}", proof),
            "Invalid channel reference")
    expected_abi = {"UNKNOWN": "unknown", "UNSUPPORTED": "armeabi-v7a"}
    require(abi == expected_abi.get(status, "arm64-v8a"), "Diagnostic ABI mismatch")
    error = diag["errno"]
    if reason == "NATIVE_ERROR":
        require(type(error) is int and 1 <= error <= 4095, "Invalid diagnostic errno")
    else:
        require(error is None, "Unexpected diagnostic errno")
    require(invalid == (reason == "SCAN_INVALID"), "Diagnostic and scan validity disagree")
    if status != "UNKNOWN":
        # Check grades and duplicates before filtering the findings.
        observed = [item for item in hits if item.startswith(APATCH_HIT[:-3] + "(")]
        require(observed == ([APATCH_HIT] if status == "MATCH" else []), "Diagnostic and findings disagree")


def _diagnostic(line: str, invalid: bool, items: list[str]) -> dict:
    reason = "SCAN_INVALID" if invalid else "MISSING" if line == "MISSING" else "INVALID"
    unknown = dict(processAbi="unknown", outcome="UNKNOWN", reason=reason,
                   errno=None, context="unknown", channelProof=None)
    if invalid or line in ("INVALID", "MISSING"):
        return unknown
    fields = line.split()
    if len(fields) != 4 or not re.fullmatch(r"-|[1-9][0-9]{0,3}", fields[3]):
        return unknown
    abi, outcome, reason, error = fields
    diag = dict(unknown, processAbi=abi, outcome=outcome, reason=reason,
                errno=None if error == "-" else int(error))
    try:
        validate_diagnostic(diag, False, items)
    except InputError:
        return unknown
    return diag


def _record(args: list[str], model: str, gate: dict | None,
            coverage: str, score: int | None, verdict: bool | None,
            items: list[str], code: int, data: dict, diagnostic: str | None) -> None:
    dest, api, abi, apk, test_apk = args
    require(re.fullmatch(r"[0-9]{2,3}", api) and 24 <= int(api) <= 999
            and abi in ("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
            and re.fullmatch(r"[A-Za-z0-9 _+()-]{1,64}", model),
            "Incomplete device metadata")
    allowed = public_items(data)
    observed = set(items)
    checks = None
    if gate:
        checks = {
            "minScore": gate["minScore"],
            "mustConclusive": gate["mustConclusive"],
            "items": {
                (item if item in allowed else f"#{i}{item[-3:]}"):
                (item in observed if code != 3 else None)
                for i, item in enumerate(gate["mustHit"], 1)
            },
        }
    sample = {
        "schema": 1, "plan": fingerprint(data), "run": uuid.uuid4().hex,
        "date": datetime.date.today().isoformat(), "source": "device",
        "method": "instrumented-L2-v2", "model": model, "api": int(api),
        "abi": abi, "policy": None, "rules": None, "db": None,
        "coverage": coverage, "score": score, "conclusive": verdict,
        "count": len(items) if code != 3 else None, "exit": code,
        "checks": checks, "hits": sorted(observed & allowed),
        "cases": {}, "combination": None,
    }
    if diagnostic is not None:
        diag = _diagnostic(diagnostic, code == 3, items)
        sample.update(schema=2, apatchDiagnostic=diag)
        print(f"APatch {diag['processAbi']} {diag['outcome']} {diag['reason']} errno={diag['errno']}")
    for name, path in (("apk", apk), ("testApk", test_apk)):
        sample[name] = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
    with pathlib.Path(dest).open("x", encoding="utf-8") as output:
        json.dump(sample, output, indent=2, sort_keys=True)
        output.write("\n")


def _scan(serial: str, model: str, args: list[str], diagnostics: bool) -> int:
    if args:
        require(serial != model and (len(serial) < 6 or serial not in model),
                "Device model contains an identifier")
    gate = _lookup(serial, model)
    data = plan()
    allowed = public_items(data)
    report, _, line = sys.stdin.read().strip().partition("\n")
    diagnostic = line if diagnostics else None
    fields = report.split()
    if fields == ["INVALID"]:
        if args:
            _record(args, model, gate, "INVALID", None, None, [], 3, data, diagnostic)
        raise InputError("Invalid L2 sample")
    require(len(fields) in (3, 4) and fields[0] in LIMITED_CHANNELS
            and re.fullmatch(r"[0-9]{1,3}", fields[1]) and int(fields[1]) <= 100
            and fields[2] in ("true", "false"), "Invalid L2 report")
    score, verdict = int(fields[1]), fields[2] == "true"
    items = fields[3].split(";") if len(fields) == 4 else []
    hits = set(items)
    code = evaluate(gate, hits, score, verdict)
    if args:
        _record(args, model, gate, fields[0], score, verdict, items, code, data, diagnostic)
    print(f"coverage={fields[0]} score={score} conclusive={fields[2]} "
          f"findings={len(items)}")
    if gate is None:
        print("[NEW-ADVERSARIAL] No profile. Verify the device and define the required findings.")
        for item in sorted(hits & allowed):
            print(f"[OBSERVED] {item}")
        return code
    for index, item in enumerate(gate["mustHit"], 1):
        status = "HIT" if item in hits else "MISS"
        label = item if item in allowed else f"#{index}{item[-3:]}"
        print(f"[{status}] {label}")
    print(f"minScore={gate['minScore']} mustConclusive={gate['mustConclusive']}")
    print("TP CERTIFIED" if code == 0 else "TP CERTIFICATION FAILED")
    return code


def main(args: list[str]) -> int:
    """Check a profile offline or read a validated scan from Bash."""
    try:
        if len(args) == 2 and args[0] == "check":
            _profile(pathlib.Path(args[1]))
            print("Valid profile")
            return 0
        require((len(args) in (3, 8) and args[0] == "tp")
                or (len(args) == 8 and args[0] == "tpdiag"), "Invalid arguments")
        return _scan(args[1], args[2], args[3:], args[0] == "tpdiag")
    except InputError as exc:
        print(f"ENV-ERROR: {exc}", file=sys.stderr)
        return 3
    except OSError:
        print("ENV-ERROR: Cannot read APK or create record", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
