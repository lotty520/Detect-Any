"""Offline SDK measurements. Retain numeric per-call aggregates only for local pairing.

For the temporary L1 check, collect SERIAL L1-temp DEST on each phone, then
use --report PIXEL_JSON REDMI_JSON. Historical experiments keep their own budgets.
"""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import subprocess
import sys

from legacy_scan_timing import PACKAGE, RUNNER, LIMIT_US

EXPERIMENTS = {name: (name + "-base", name + "-final") for name in ("M4", "M5")}
L1_VERSIONS = {version: name for name, pair in EXPERIMENTS.items() for version in pair}
TIERS = {"A": ("L1", "L2"), "B": ("L1",), "C": ("L1", "L2"), **dict.fromkeys(L1_VERSIONS, ("L1",))}
TEMP_VERSION = "L1-temp"
TIERS[TEMP_VERSION] = ("L1",)
# P95 and per-call maximum, in microseconds. Retire before release review.
TEMP_LIMITS = {"cold": (250_000, LIMIT_US["L1"]["combined"]), "warm": (70_000, 80_000)}
STATES = {"OK", "CANCELLED", "REJECTED", "TIMEOUT", "EXCEPTION", "LINKAGE",
          "BUSY", "CLOSED", "DUPLICATE", "UNAVAILABLE"}
METRICS = ("api_us", "total_us", "collect_us", "planned", "payloads", "envelope_B", "request_B", "allocated_B")


def parse(output, tier, load, index):
    tag = "INSTRUMENTATION_STATUS: sdkPerf="
    lines = [line.split(tag, 1)[1] for line in output.splitlines() if tag in line]
    if len(lines) != 1 or "OK (1 test)" not in output.splitlines():
        raise ValueError("Missing or failed process")
    t, mode, seq, valid, init, state, *rows = lines[0].split()
    if (t, mode, seq) != (tier, load, str(index)) or valid not in ("true", "false"):
        raise ValueError("Incorrect group")
    if state not in STATES or int(init) < 0 or len(rows) > 11 or (state != "OK" and rows):
        raise ValueError("Invalid initialization")
    calls = []
    for n, line in enumerate(rows):
        pos, status, *values, coverage = line.split(",")
        if int(pos) != n or status not in STATES or len(values) != len(METRICS):
            raise ValueError("Invalid call sequence")
        numbers = list(map(int, values))
        api, total, collect, planned, count, envelope, size, allocated = numbers
        if min(numbers) < -1 or api < 0 or total < api or collect > api or (n and total != api):
            raise ValueError("Invalid timing")
        if not n and total < int(init) + api:
            raise ValueError("Missing initialization")
        if status == "OK":
            blocks = list(map(int, coverage.split(".")))
            if (planned != (4 if tier == "L1" else 13) or len(blocks) != planned
                    or not all(1 <= x <= 7 for x in blocks) or sum(x in (1, 2) for x in blocks) != count
                    or collect < 0 or not 0 < envelope <= size):
                raise ValueError("Invalid coverage")
        elif coverage != "-" or envelope != -1:
            raise ValueError("Unexpected payload on failure")
        calls.append([status, *numbers, coverage])
    return dict(init=int(init), state=state, valid=valid == "true", calls=calls)


def loads():
    for index in range(10):
        for load in (("busy", "idle") if index % 2 else ("idle", "busy")):
            yield load, index


def schedule(version):
    for load, index in loads():
        for tier in TIERS[version]:
            yield tier, load, index


def run(serial, version, dest):
    run_matrix(serial, version, dest, schedule(version), ".SdkTimingDeviceTest", parse)


def run_matrix(serial, version, dest, plan, test, decode, extra=()):
    def adb(*args):
        return subprocess.run(["adb", "-s", serial, "shell", *args], capture_output=True,
                              check=True, text=True, timeout=150).stdout.strip()

    def fingerprints():
        files = [adb("pm", "path", pkg).removeprefix("package:") for pkg in (PACKAGE, PACKAGE + ".test")]
        return [adb("sha256sum", name).split()[0] for name in files]

    device = adb("getprop", "ro.product.model")
    if device not in ("Pixel 8", "23124RN87C"):
        raise ValueError("Unexpected device model")
    hashes = fingerprints()
    if dest.exists():
        raise ValueError("Output exists")
    groups = {}
    for tier, load, index in plan:
        adb("am", "force-stop", PACKAGE)
        output = adb("am", "instrument", "-w", "-e", "perfTier", tier, "-e", "perfLoad", load,
                     "-e", "perfIndex", str(index), *extra, "-e", "class", PACKAGE + test, RUNNER)
        key = f"{tier}/{load}/{index}"
        groups[key] = decode(output, tier, load, index)
        print(key, groups[key]["valid"], len(groups[key]["calls"]), flush=True)
    if hashes != fingerprints():
        raise ValueError("Installed build changed")
    with dest.open("x") as file:
        json.dump(dict(version=version, model=device, hashes=hashes, groups=groups), file)


def grouped(record):
    version = record["version"]
    if version not in TIERS or len(record["hashes"]) != 2:
        raise ValueError("Unknown build")
    groups = record["groups"]
    result = {}
    if len(groups) != len(list(schedule(version))):
        raise ValueError("Incomplete process matrix")
    for tier, load, index in schedule(version):
        group = groups.get(f"{tier}/{load}/{index}")
        if not group or not group["valid"] or group["state"] != "OK" or len(group["calls"]) != 11:
            raise ValueError(f"Incomplete process {tier}/{load}/{index}")
        for n, call in enumerate(group["calls"]):
            key = (tier, load, "warm" if n else "cold")
            result.setdefault(key, []).append([*call, -1 if n else group["init"]])
    return result


def stats(values):
    if not values or None in values:
        return "NA"
    ordered = sorted(values)
    return "/".join(str(ordered[math.ceil(p * len(ordered)) - 1]) for p in (.5, .95, .99, 1))


def compare(before, after):
    if (before["model"] != after["model"] or before["version"] >= after["version"]
            or L1_VERSIONS.get(before["version"]) != L1_VERSIONS.get(after["version"])
            or before["hashes"][0] == after["hashes"][0] or before["hashes"][1] != after["hashes"][1]):
        raise ValueError("Incomparable builds")
    a, b = grouped(before), grouped(after)
    for key in sorted(a.keys() & b.keys()):
        pairs = list(zip(a[key], b[key]))
        def delta(i):
            return stats([v[i] - u[i] if min(u[i], v[i]) >= 0 and u[0] == v[0] == "OK" else None
                          for u, v in pairs])
        yield (*key, len(pairs), sum(u[-2] != v[-2] for u, v in pairs),
               delta(2), delta(1), delta(3), delta(8))


def summarize(record):
    for (tier, load, phase), rows in sorted(grouped(record).items()):
        limit = LIMIT_US[tier]["warm" if phase == "warm" else "combined"]
        def column(i):
            return stats([r[i] if r[i] >= 0 else None for r in rows])
        states = Counter(row[0] for row in rows)
        coverage = Counter(row[-2] for row in rows)
        yield (tier, load, phase, len(rows), len(rows) - states["OK"], states["TIMEOUT"],
               sum(r[2] > limit for r in rows), sum(r[6] > 16384 for r in rows),
               column(-1), column(2), column(1), column(3), column(8), column(6), column(7),
               ",".join(f"{s}={n}" for s, n in sorted(coverage.items())))


def attempts(record):
    """Keep observed terminal states visible even when strict pairing must fail."""
    groups = record["groups"]
    plan = list(schedule(record["version"]))
    calls = Counter()
    init_failures = invalid_load = 0
    for tier, load, index in plan:
        group = groups.get(f"{tier}/{load}/{index}")
        if group:
            calls.update(row[0] for row in group["calls"])
            init_failures += group["state"] != "OK"
            invalid_load += not group["valid"]
    planned = 11 * len(plan)
    observed = sum(calls.values())
    return dict(planned=planned, observed=observed, missing=planned - observed,
                failed=observed - calls["OK"], init_failures=init_failures,
                invalid_load=invalid_load, states=dict(sorted(calls.items())))


def candidate_lines(record):
    """L1 candidate timings are independent of product windows and coverage checks."""
    if record["version"] not in L1_VERSIONS and record["version"] != TEMP_VERSION:
        raise ValueError("Expected L1 experiment")
    for (tier, load, phase), rows in sorted(grouped(record).items()):
        limit = 100_000 if phase == "cold" else 50_000
        p95 = sorted(row[2] for row in rows)[math.ceil(.95 * len(rows)) - 1]
        yield tier, load, phase, p95, limit, p95 <= limit


def temporary_lines(record):
    if record["version"] != TEMP_VERSION:
        raise ValueError("Expected temporary L1 measurement")
    groups = grouped(record)
    for tier, load, phase, p95, _, _ in candidate_lines(record):
        rows = groups[tier, load, phase]
        limit, cap = TEMP_LIMITS[phase]
        peak = max(row[2] for row in rows)
        # M5-final offline baseline (OK / PARTIAL / PARTIAL / OK).
        invalid = sum(row[0] != "OK" or row[4:6] != [4, 4] or row[-2] != "1.2.2.1"
                      or not 0 < row[6] <= 16384 for row in rows)
        yield tier, load, phase, p95, limit, peak, cap, invalid, not invalid and p95 <= limit and peak <= cap


def report(records):
    if not records:
        raise ValueError("No results")
    versions = {}
    models = set()
    for data in records:
        version, model = data["version"], data["model"]
        if model not in ("Pixel 8", "23124RN87C") or (version, model) in models:
            raise ValueError("Unexpected or duplicate device")
        models.add((version, model))
        if versions.setdefault(version, data["hashes"]) != data["hashes"]:
            raise ValueError("Mixed APK pair")
    if TEMP_VERSION in versions and len(versions) != 1:
        raise ValueError("Temporary L1 measurements require a separate report")
    for name, pair in EXPERIMENTS.items():
        if set(versions).intersection(pair) and set(versions) != set(pair):
            raise ValueError(f"Expected both {name} versions only")
    for version in versions:
        if sum(v == version for v, _ in models) != 2:
            raise ValueError("Missing device")
    for data in records:
        print(data["version"], data["model"], *data["hashes"])
        print(json.dumps(attempts(data), sort_keys=True))
    for data in records:
        grouped(data)
    passed = True
    for data in records:
        print(data["version"], data["model"])
        print("tier load phase n fail timeout over oversize init_us total_us api_us collect_us allocated_B envelope_B request_B coverage")
        for row in summarize(data):
            print(*row)
        if data["version"] in L1_VERSIONS or data["version"] == TEMP_VERSION:
            print("tier load phase p95_us candidate_us within_time")
            for row in candidate_lines(data):
                print(*row)
        if data["version"] == TEMP_VERSION:
            print("tier load phase p95_us temp_p95_us max_us temp_cap_us invalid temp_pass")
            for row in temporary_lines(data):
                print(*row)
                passed = passed and row[-1]
        for prior in records:
            if prior["version"] < data["version"] and prior["model"] == data["model"]:
                print(prior["version"], "->", data["version"], "tier load phase n coverage_changes total_us api_us collect_us allocated_B")
                for row in compare(prior, data):
                    print(*row)
    if TEMP_VERSION in versions:
        print("L1-temp", "PASS" if passed else "FAIL")
    return passed


if __name__ == "__main__":
    if sys.argv[1:2] == ["--report"]:
        sys.exit(0 if report([json.loads(Path(path).read_text()) for path in sys.argv[2:]]) else 1)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("version", choices=TIERS)
    parser.add_argument("dest", type=Path)
    args = parser.parse_args()
    run(args.serial, args.version, args.dest)
