"""M6 diagnostic. Sample only the installed test host. Never persist instrumentation text."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
from statistics import median
import sys

import sdk_timing as sdk

TESTS = {"api": ".SdkTimingDeviceTest#local", "stages": ".PilotCollectorDeviceTest#quickCpuBreakdown"}
STAGES = ("auth", "grant", "native", "prepare", "run", "encode", "finish",
          "path", "property", "read", "project")
OFFSETS = ("path_start", "property_start", "join")
MODELS = ("Pixel 8", "23124RN87C")


def field(output, name):
    tag = f"INSTRUMENTATION_STATUS: {name}="
    lines = [line.split(tag, 1)[1] for line in output.splitlines() if tag in line]
    if len(lines) != 1 or "OK (1 test)" not in output.splitlines():
        raise ValueError("Missing or duplicate measurement")
    return lines[0]


def parse_api(output, tier, load, index):
    group = sdk.parse(output, tier, load, index)
    cpu = list(map(int, field(output, "sdkCpuUs").split(",")))
    if len(cpu) != 1 + len(group["calls"]) or min(cpu) < 0:
        raise ValueError("Incomplete CPU series")
    return dict(group, cpu=cpu)


def parse_stages(output, tier, load, index):
    mode, seq, valid, *rows = field(output, "quickCpuUs").split()
    if (tier, mode, seq) != ("L1", load, str(index)) or valid not in ("true", "false"):
        raise ValueError("Unexpected process")
    calls = []
    for i, row in enumerate(rows):
        pos, *numbers, coverage = row.split(",")
        values = list(map(int, numbers))
        if pos != str(i) or len(values) != 2 * len(STAGES) + len(OFFSETS) or min(values) < 0:
            raise ValueError("Invalid CPU pair or offset")
        if not re.fullmatch(r"[1-7](\.[1-7]){3}", coverage):
            raise ValueError("Invalid coverage")
        calls.append([*values, coverage])
    if len(calls) != 11:
        raise ValueError("Incomplete sample")
    return dict(valid=valid == "true", calls=calls)


def run(serial, host, dest):
    plan = (("L1", load, index) for load, index in sdk.loads())
    sdk.run_matrix(serial, host, dest, plan, TESTS[host], parse_api if host == "api" else parse_stages,
                   ("-e", "perfCpu", "true"))


def pairs(group, host, n):
    row = group["calls"][n]
    if host == "api":
        return {"api": (row[1], group["cpu"][n + 1])}
    return {stage: tuple(row[2*i:2*i+2]) for i, stage in enumerate(STAGES)}


def distribution(values):
    return "/".join(sdk.stats(values).split("/")[:2])


def worker_ends(row):
    def wall(stage):
        return row[2 * STAGES.index(stage)]

    path_start, property_start, join = row[-4:-1]
    path_end = path_start + wall("path")
    property_end = property_start + wall("property")
    # Each offset, duration and join is truncated separately to whole microseconds.
    residual = wall("run") - max(path_end, property_end) - join
    if not 0 <= residual <= 2 or wall("read") + wall("project") > wall("property"):
        raise ValueError("Inconsistent worker intervals")
    return path_end, property_end


def paired_changes(groups, host, stage):
    """Compare equal-sized halves within each process, keeping wall and CPU paired."""
    changes = []
    for group in groups:
        rows = [pairs(group, host, n)[stage] for n in range(1, 11)]
        triples = [(w, c, w - c) for w, c in rows]
        changes.append(tuple(median(col[5:]) - median(col[:5]) for col in zip(*triples)))
    return changes


def summarize(record, load):
    host = record["version"]
    groups = [record["groups"][f"L1/{load}/{i}"] for i in range(10)]
    if host == "api":
        yield "first", "factory", [(g["init"], g["cpu"][0]) for g in groups]
    for phase, indices in (("first", [0]), ("early", range(1, 6)), ("late", range(6, 11)),
                           ("warm", range(1, 11))):
        samples = [pairs(g, host, n) for g in groups for n in indices]
        for stage in samples[0]:
            yield phase, stage, [sample[stage] for sample in samples]


def validate(records):
    required = {(host, model) for host in TESTS for model in MODELS}
    if len(records) != len(required) or {(r["version"], r["model"]) for r in records} != required:
        raise ValueError("Missing or duplicate device/host")
    hashes = {}
    for r in records:
        host = r["version"]
        if (len(r["hashes"]) != 2 or not all(re.fullmatch(r"[a-f0-9]{64}", h) for h in r["hashes"])
                or hashes.setdefault(host, r["hashes"]) != r["hashes"]):
            raise ValueError("Mixed APK pair")
        if set(r["groups"]) != {f"L1/{load}/{i}" for load, i in sdk.loads()}:
            raise ValueError("Wrong process matrix")
        for g in r["groups"].values():
            if not g["valid"] or len(g["calls"]) != 11:
                raise ValueError("Incomplete process or short-lived load")
            if host == "api":
                if g["state"] != "OK" or any(c[0] != "OK" for c in g["calls"]):
                    raise ValueError("Failed API attempts, inspect terminal counts")
                if len(g["cpu"]) != 12 or min(g["cpu"]) < 0:
                    raise ValueError("Invalid API CPU series")
            else:
                for row in g["calls"]:
                    if len(row) != 2 * len(STAGES) + len(OFFSETS) + 1 or min(row[:-1]) < 0:
                        raise ValueError("Invalid stage series")
                    worker_ends(row)
    if hashes["api"] == hashes["stages"]:
        raise ValueError("Hosts have the same package pair")


def report(records):
    for r in records:
        if r["version"] == "api":
            print(r["model"], "terminal", dict(Counter(c[0] for g in r["groups"].values() for c in g["calls"])))
    validate(records)
    for r in records:
        host = r["version"]
        print(host, r["model"], *r["hashes"])
        for load in ("idle", "busy"):
            groups = [r["groups"][f"L1/{load}/{i}"] for i in range(10)]
            print(load, "coverage", dict(Counter(c[-1] for g in groups for c in g["calls"])))
            print("phase stage n wall_us cpu_us wall_minus_cpu_us negative_gaps")
            for phase, stage, values in summarize(r, load):
                gaps = [w - c for w, c in values]
                print(phase, stage, len(values), distribution([w for w, _ in values]),
                      distribution([c for _, c in values]), distribution(gaps), sum(g < 0 for g in gaps))
            print("paired_stage late_minus_early_wall_us cpu_us gap_us cpu_increases")
            for stage in (("api",) if host == "api" else STAGES):
                changes = paired_changes(groups, host, stage)
                print(stage, *(distribution(list(col)) for col in zip(*changes)),
                      sum(cpu > 0 for _, cpu, _ in changes))
            if host == "api":
                for phase, indices, line in (("first", [0], 100000), ("warm", range(1, 11), 50000)):
                    totals = [g["calls"][n][2] for g in groups for n in indices]
                    print(phase, "total_us", distribution(totals), "above", line, sum(t > line for t in totals))
                print("over_50ms_by_position", *[sum(g["calls"][n][2] > 50000 for g in groups) for n in range(1, 11)])
            else:
                for phase, indices in (("first", [0]), ("warm", range(1, 11))):
                    ends = [worker_ends(g["calls"][n]) for g in groups for n in indices]
                    print(phase, "property_ends_after_path", sum(b > a for a, b in ends), "of", len(ends))
                for i, offset in enumerate(OFFSETS):
                    print(offset, "first/warm_us", distribution([g["calls"][0][2*len(STAGES)+i] for g in groups]),
                          distribution([c[2*len(STAGES)+i] for g in groups for c in g["calls"][1:]]))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--report"]:
        report([json.loads(Path(f).read_text()) for f in sys.argv[2:]])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("serial")
        parser.add_argument("host", choices=TESTS)
        parser.add_argument("dest", type=Path)
        args = parser.parse_args()
        run(args.serial, args.host, args.dest)
