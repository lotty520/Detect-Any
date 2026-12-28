"""Offline, paired measurements. Output includes only timings, sizes and timeout counts."""
import argparse
from collections import defaultdict
import math
import subprocess

from legacy_scan_timing import PACKAGE, RUNNER, LIMIT_US, over_budget


METRICS = ("total_us", "scan_us", "encode_us", "admit_us", "strategy_us", "output_us",
           "request_B", "allocated_B", "timeouts", "guard_us", "queue_us", "execution_us",
           "prepare_us", "hwm_KiB", "threads", "objects", "incomplete_flag", "limited_flag")


def sample(serial, tier, load, enabled):
    def shell(*args):
        return subprocess.run(["adb", "-s", serial, "shell", *args], check=True,
                              text=True, capture_output=True, timeout=90).stdout
    shell("am", "force-stop", PACKAGE)
    output = shell("am", "instrument", "-w", "-e", "tier", tier, "-e", "load", load,
                   "-e", "shadow", enabled, "-e", "class", PACKAGE + ".PilotTimingTest", RUNNER)
    return parse(output, tier, load, enabled)


def parse(output, tier, load, enabled):
    prefix = "INSTRUMENTATION_STATUS: paired="
    rows = [line.split(prefix)[1] for line in output.splitlines() if prefix in line]
    if len(rows) != 1 or "OK (1 test)" not in output:
        raise RuntimeError(f"Invalid timing run {tier} {load} {enabled}")
    a, b, c, init, *samples = rows[0].split()
    if (a, b, c) != (tier, load, enabled) or len(samples) != 6:
        raise ValueError("Invalid group or sample count")
    values = [tuple(map(int, row.split(","))) for row in samples]
    active = tier == "L1" and enabled == "1"
    for row in values:
        if (len(row) != len(METRICS) or not 0 < row[1] <= row[0] or int(init) <= 0
                or any(value < (-1 if i in (7, 10, 11, 13, 14, 15) else 0)
                       for i, value in enumerate(row))
                or (row[6] > 0) != active or (not active and any(row[2:6] + row[12:13]))
                or row[16] + row[17] > 1):
            raise ValueError("Invalid measurement")
    return int(init), values


def summary(rows):
    values = sorted(rows)
    return " ".join(str(values[math.ceil(p * len(rows)) - 1]) for p in (.50, .95, .99, 1))


def compare(rows, other, warm):
    if len(rows) != len(other) or len(rows) != (15 if warm else 3):
        raise ValueError("Unpaired group")
    return [tuple(None if x == -1 or y == -1 else y-x for x, y in zip(a, b))
            for a, b in zip(rows, other)]


def stages(data, delta):
    for i in range(len(data[0])):
        values = [row[i] for row in data]
        if None in values or (not delta and -1 in values):
            yield "NA"
        else:
            yield summary(values).replace(" ", "/")


def resource_counts(diff):
    """M0 single-scan limits. A full request bounds the enclosed envelope from above."""
    for name, limit in (("encode_us", 500), ("allocated_B", 128 * 1024),
                        ("objects", 512), ("request_B", 16 * 1024)):
        index = METRICS.index(name)
        values = [row[index] for row in diff]
        yield sum(v is not None and v > limit for v in values)
        yield values.count(None)


def run(serial, resources=False):
    groups = defaultdict(list)
    for n in range(3):
        for load in (("idle", "busy") if n % 2 == 0 else ("busy", "idle")):
            for tier in LIMIT_US:
                pair = {mode: sample(serial, tier, load, mode) for mode in ("01" if n % 2 == 0 else "10")}
                for mode, (init, scans) in pair.items():
                    groups[tier, load, "init", mode].append((init,))
                    groups[tier, load, "combined", mode].append((init + scans[0][0],))
                    groups[tier, load, "cold", mode].extend(scans[:1])
                    groups[tier, load, "warm", mode].extend(scans[1:])
                print("completed", n+1, tier, load, flush=True)
    counts_by_group = []
    print("tier load phase mode n over timeout incomplete limited", *METRICS)
    for (tier, load, phase, mode), rows in sorted(groups.items()):
        if mode != "0":
            continue
        other = groups[tier, load, phase, "1"]
        diff = compare(rows, other, phase == "warm")
        if resources and tier == "L1" and phase in ("cold", "warm"):
            counts_by_group.append((load, phase, len(diff), *resource_counts(diff)))
        for label, data in (("off", rows), ("on", other), ("delta", diff)):
            counts = phase in ("cold", "warm") and label != "delta"
            print(tier, load, phase, label, len(data),
                  over_budget(tier, phase, data) if label != "delta" else "-",
                  sum(x[8] > 0 for x in data) if counts else "-",
                  sum(x[16] for x in data) if counts else "-",
                  sum(x[17] for x in data) if counts else "-",
                  *stages(data, label == "delta"))
    if resources:
        print("load phase pairs encode_over encode_na bytes_over bytes_na",
              "objects_over objects_na request_over request_na")
        for row in counts_by_group:
            print(*row)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("--resources", action="store_true", help="Append L1 paired resource counts")
    args = parser.parse_args()
    run(args.serial, args.resources)
