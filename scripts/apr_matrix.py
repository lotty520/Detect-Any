"""APR-FR-007/008/010/011. Offline, redacted projections. Never modifies TP gates."""
from __future__ import annotations

import json
import pathlib
import re
import sys
from collections import Counter, defaultdict

import tp_certify as tp
import tp_matrix as matrix
from tp_certify import require


def ratio(n, d):
    return [n, d] if d else None


def runtime(records):
    """Use the original validator, run merge, channel classifier and signed-off hit IDs."""
    plan = tp.plan()
    case = plan["targets"]["apatch"]["runtime"]
    groups = defaultdict(Counter)
    excluded = Counter()
    for row in matrix._merge(records, plan):
        fact = row["cases"].get("apatch.runtime")
        diag = row.get("apatchDiagnostic")
        if row["source"] != "device" or not fact:
            excluded["not_device_runtime"] += 1
            continue
        state, _ = matrix._classify(row, case, "runtime", fact, diag)
        manager = row["cases"].get("apatch.install", {})
        key = (matrix._group_key(row)[:16], fact["version"] or "?",
               manager.get("version") if manager.get("proof") else "?",
               (diag or {}).get("processAbi"), (diag or {}).get("context"))
        counts = groups[key]
        counts[state] += 1
        if row["exit"] == 3 or row["coverage"] == "INVALID":
            counts["invalid_report"] += 1
        elif not diag or diag["context"] != "ordinary" or diag["outcome"] == "UNKNOWN":
            counts["no_ordinary_diagnostic"] += 1
        elif not all((row["db"], row["rules"], row["policy"], fact["proof"],
                      fact["version"], fact["enabled"])):
            counts["unverified"] += 1
        else:
            counts["eligible"] += 1
            if diag["outcome"] == "MATCH" and set(case["expect"]) <= set(row["hits"]):
                counts["found"] += 1
            else:
                counts[diag["reason"]] += 1
    return {"excluded": dict(excluded), "groups": [
        dict(group=k, strict=ratio(c[matrix.HIT], c[matrix.HIT] + c[matrix.MISS]),
             ordinary_l2=ratio(c["found"], c["eligible"]), counts=dict(c))
        for k, c in sorted(groups.items(), key=lambda item: str(item[0]))]}


# References are reviewed externally. No switch or detector output is accepted as proof.
def assess_effect(r):
    if r["root"] == "no" or r["reference"] == "outside":
        return "na", None
    if r["root"] != "yes":
        return "unknown", "hide_root_unknown"
    if r["reference"] != "paired":
        return "unknown", "hide_reference_" + r["reference"]
    if r["target"] != "yes":
        return "unknown", "hide_target_" + r["target"]
    if r["independent"] == "unknown" or r["visible"] == "unknown":
        return "unknown", "hide_incomplete"
    if r["independent"] == "changed" and r["visible"] == "no":
        return "yes", None
    if r["independent"] == "unchanged" and r["visible"] == "yes":
        return "no", None
    return "unknown", "hide_inconsistent"


def effect(r):
    return assess_effect(r)[0]


def truth(r):
    layer = r["layer"]
    if layer == "hide":
        return effect(r)
    if layer == "root":
        return r["root"]
    if layer == "host":
        return {"apatch": "yes", "ksu_only": "no", "absent": "no"}.get(r["host"], "unknown")
    if layer == "component":
        if r["target"] == "na":
            return "na"
        if r["target"] == "no":
            return "no" if r["load"] == "unknown" else "unknown"
        return {"lkm": "yes", "both": "yes", "boot": "na"}.get(r["load"], "unknown")
    if layer == "mount":
        backend, kind = r["backend"], r["object"]
        if backend == "unknown":
            return "unknown"
        if backend == "vfs" and kind == "none":
            return "na"
        if kind == "none" or kind not in {
            "overlay": {"overlay"}, "magic": {"bind"}, "vfs": {"virtual"},
            "mixed": {"bind", "overlay", "virtual"},
        }[backend]:
            return "unknown"
    return r["target"]


ENUMS = {
    "tier": "L2 L3", "abi": "arm64-v8a armeabi-v7a unknown",
    "launch": "normal instrumented unknown", "identity": "ordinary other unknown",
    "grant": "yes no unknown", "excluded": "yes no unknown",
    "load": "lkm boot both unknown", "backend": "overlay magic vfs mixed unknown",
    "object": "overlay bind virtual none", "host": "apatch ksu_only both absent unknown",
    "layer": "component layout host mount root hide", "target": "yes no unknown na",
    "root": "yes no unknown", "reference": "paired outside expired conflict permission namespace "
        "changed_target wrong_window invisible switch shell failed unlocked software unknown",
    "independent": "changed unchanged unknown", "visible": "yes no unknown",
    "old": "hit miss unknown", "new": "hit miss unknown", "candidate": "hit miss unknown",
    "report": "valid invalid", "pair": "same missing mismatch", "attempt": "main retry",
    "origin": "device synthetic", "role": "positive near clean unknown",
    "type_check": "match mismatch unknown na",
    "module": "yes no unknown", "provider": "verified different unknown",
}
NUMBERS = "device family system session scan build test_build db rules revision source".split()
VERSIONS = ["runtime", "manager"]
GROUP = "origin family system build test_build db rules revision abi tier launch identity grant excluded load backend layer runtime manager host role module provider".split()
# APR-NFR-003: reference devices, hosts and outcomes differ within one validation scope.
# They must retain separate denominators but share any confirmed counterexample.
SCOPE = ("origin", "build", "test_build", "db", "rules", "revision", "layer", "target_id",
         "abi", "tier", "launch", "identity", "grant", "excluded", "load", "backend")


def validate(row):
    require(isinstance(row, dict) and set(row) == set(ENUMS).union(NUMBERS, VERSIONS), "Invalid APR fields")
    for k, values in ENUMS.items():
        require(row[k] in values.split(), "Invalid APR category")
    for k in NUMBERS:
        require(type(row[k]) is int and 0 < row[k] <= 999999, "Invalid anonymous reference")
    for k in VERSIONS:
        require(isinstance(row[k], str) and re.fullmatch(r"(?:[0-9]{1,8}[.]){0,3}[0-9]{1,8}|unknown",
                                                       row[k]), "Invalid version")


def target_id(row):
    # Different targets and attribution sources can be inspected in the same scan.
    return row["source"] if row["layer"] in ("mount", "host", "hide") else 0


def paired(records):
    unique = {}
    scans = {}
    for row in records:
        validate(row)
        # Bind a scan to its original session and a single frozen environment.
        scan_id = (row["origin"], row["device"], row["scan"])
        context = tuple(row[k] for k in ("session", "attempt", "family", "system", "build", "test_build",
                                          "db", "rules", "abi", "tier", "launch", "identity", "grant",
                                          "excluded", "report", "runtime", "manager", "load", "host", "root"))
        require(scans.setdefault(scan_id, context) == context, "Conflicting scan")
        # One preregistered main per session/layer/source. A retry cannot rewrite the main.
        key = tuple(row[k] for k in ("origin", "session", "device", "revision", "layer"))
        key += (target_id(row),)
        if row["attempt"] == "retry":
            key += ("retry", row["scan"])
        require(unique.setdefault(key, row) == row, "Conflicting APR record")
    groups = defaultdict(list)
    for r in unique.values():
        key = tuple(r[k] for k in GROUP) + (effect(r), target_id(r))
        groups[key].append(r)
    reports = [dict(group=dict(zip(GROUP + ["effect", "target_id"], key)), **summary(rows))
               for key, rows in sorted(groups.items())]
    failed_scopes = set()
    for report in reports:
        scope = report["group"]
        if scope["origin"] == "device" and negative_failures(report):
            failed_scopes.add(tuple(scope[k] for k in SCOPE))
    for report in reports:
        if tuple(report["group"][k] for k in SCOPE) in failed_scopes and not negative_failures(report):
            report["scope_counterexample"] = True
    return reports


def summary(rows):
    c = Counter()
    devices = set()
    # Preserve repeatability separately. A stable observation still needs independent truth.
    main = {(r["device"], r["session"]): r for r in rows if r["attempt"] == "main"}
    for r in rows:
        if r["attempt"] != "main":
            c["retry"] += 1
            first = main.get((r["device"], r["session"]))
            if not first or any(x["report"] != "valid" or x["pair"] != "same" for x in (first, r)):
                c["repeat_unpaired"] += 1
            elif "unknown" in (first["new"], r["new"]):
                c["repeat_unknown"] += 1
            else:
                c["repeat_same" if first["new"] == r["new"] else "repeat_changed"] += 1
            continue
        c["main"] += 1
        devices.add(r["device"])
        if r["report"] != "valid":
            c["invalid"] += 1
            continue
        c["valid"] += 1
        if r["pair"] != "same":
            c[r["pair"]] += 1
            continue
        c["type_" + r["type_check"]] += 1
        c["observed_" + r["candidate"]] += 1
        c["baseline_result_" + r["old"]] += 1
        c["combined_result_" + r["new"]] += 1
        label, reason = assess_effect(r) if r["layer"] == "hide" else (truth(r), None)
        if label in ("na", "unknown"):
            c[label] += 1
            if reason:
                c[reason] += 1
            continue
        old, new, observation = r["old"], r["new"], r["candidate"]
        if label == "no":
            if observation == "unknown":
                c["negative_candidate_unknown"] += 1
            else:
                c["negative_candidate"] += 1
                c["candidate_errors"] += observation == "hit"
            if new == "unknown":
                c["negative_unknown"] += 1
            else:
                c["negative"] += 1
                c["errors"] += new == "hit"
            continue
        c["positive"] += 1
        c["baseline"] += old == "hit"
        c["combined"] += new == "hit"
        c["observation"] += observation == "hit"
        c["candidate_decidable"] += observation != "unknown"
        if r["layer"] == "mount" and r["object"] == "overlay" and observation == "hit":
            c["unverified_type"] += r["type_check"] != "match"
        c["overlap"] += old == new == "hit"
        c["observation_overlap"] += old == observation == "hit"
        c["unreadable"] += observation == "unknown"
        if "unknown" in (old, new):
            c["uncertain"] += 1
            c["uncertain_change"] += old != new
            continue
        c["decidable"] += 1
        if old == "miss" and new == "hit":
            c["gain"] += 1
            c["attributed_gain"] += observation == "hit"
        c["loss"] += old == "hit" and new == "miss"
    n = c["positive"]
    metric = {"host": "misattribution", "root": "upgrade", "hide": "upgrade"}.get(rows[0]["layer"], "false_positive")
    return dict(devices=len(devices), valid=ratio(c["valid"], c["main"]),
                rates={k: ratio(c[k], n) for k in ("baseline", "combined", "observation", "overlap",
                                                    "gain", "loss")},
                net_pp=100 * (c["combined"] - c["baseline"]) / n if n else None,
                candidate_hit_rate=ratio(c["observation"], c["candidate_decidable"]),
                negative_metric=metric, errors=ratio(c["errors"], c["negative"]),
                candidate_errors=ratio(c["candidate_errors"], c["negative_candidate"]), counts=dict(c))


def negative_failures(group):
    counts = group["counts"]
    failures = []
    if counts.get("errors"):
        failures.append(group["negative_metric"])
    if counts.get("candidate_errors"):
        failures.append("candidate_false_positive")
    return failures


def review(group, *, current=True, counterexample=False, shared_failure=False, direct=False,
           controls=False, clean_vendors=None, certified=False, hidden_pair=False):
    """APR-NFR-003. Never infer approval, vendor count or independent truth from detections."""
    scope, counts = group["group"], group["counts"]
    failures = []
    if shared_failure:
        failures.append("shared_failure")
    if current and counterexample:
        failures.append("counterexample")
    if current and scope["origin"] == "device":
        failures.extend(negative_failures(group))
        if group.get("scope_counterexample"):
            failures.append("scope_counterexample")
    if failures:
        return dict(observation="reject", increment="reject", reasons=failures)

    gaps = [key for key in ("unknown", "invalid", "mismatch", "missing", "uncertain", "unreadable",
                            "negative_unknown", "negative_candidate_unknown", "unverified_type")
            if counts.get(key)]
    if not current:
        gaps.append("expired")
    if scope["origin"] != "device" or scope["identity"] != "ordinary":
        gaps.append("no_ordinary_device")
    if scope["abi"] == "unknown" or scope["runtime"] == "unknown":
        gaps.append("unknown_environment")
    if not counts.get("decidable"):
        gaps.append("no_decidable_positive")
    if counts.get("na"):
        gaps.append("not_applicable")
    if not controls:
        gaps.append("near_controls")
    if clean_vendors is None or clean_vendors < 2:
        gaps.append("clean_vendors")
    if not certified:
        gaps.append("dual_certification")
    if scope["layer"] == "hide" and not hidden_pair:
        gaps.append("independent_hide_pair")

    eligible = not gaps
    observed = "pass" if eligible and direct and counts.get("observation") else "pending"
    if not direct or not counts.get("observation"):
        gaps.append("no_direct_hit")
    increment = "pending"
    if (scope["launch"], scope["grant"]) != ("normal", "no"):
        gaps.append("no_ungranted_launch")
    elif eligible:
        if counts.get("loss") or not counts.get("gain"):
            increment = "reject"
            gaps.append("loss" if counts.get("loss") else "no_gain")
        elif not counts.get("attributed_gain"):
            gaps.append("no_same_scan_gain")
        else:
            increment = observed
    return dict(observation=observed, increment=increment, reasons=gaps)


def decision(group, **evidence):
    result = review(group, **evidence)
    return result["observation"], result["increment"]


def main(args):
    try:
        require(args, "Missing inputs")
        history, observations = [], []
        for path in args:
            data = tp.load(pathlib.Path(path))
            if set(data) == {"apr1"}:
                require(isinstance(data["apr1"], list), "Invalid APR batch")
                observations.extend(data["apr1"])
            else:
                history.append(data)
        groups = paired(observations)
        for group in groups:
            # Input records alone cannot replace the signed-off, scope-specific control sheet.
            group["preliminary"] = review(group)
        print(json.dumps(dict(runtime=runtime(history), paired=groups), sort_keys=True))
        return 0
    except tp.InputError:
        print("ENV-ERROR: invalid or conflicting review input", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
