"""Measure an installed offline debug build. Print timing aggregates only."""

import argparse
import math
import statistics
import subprocess
from collections import defaultdict

PACKAGE = "com.detectany.app"
RUNNER = PACKAGE + ".test/androidx.test.runner.AndroidJUnitRunner"
LIMIT_US = {
    "L1": {"combined": 500_000, "warm": 60_000},
    "L2": {"combined": 2_500_000, "warm": 1_500_000},
}
# Frozen M0 incremental caps are independent of the product's first-scan budget.
INCREMENT_CAP_US = {"L1": 500, "L2": 75_000}


def over_budget(tier, phase, rows):
    limit = LIMIT_US[tier].get(phase)
    if limit is None:
        return "-"
    return sum(row[0] > limit for row in rows)


def measure(serial, tier, load):
    def shell(*args):
        return subprocess.run(
            ["adb", "-s", serial, "shell", *args],
            capture_output=True, text=True, check=True, timeout=90,
        ).stdout

    shell("am", "force-stop", PACKAGE)
    result = shell("am", "instrument", "-w", "-e", "legacyTier", tier,
                   "-e", "legacyLoad", load, "-e", "class",
                   PACKAGE + ".LegacyScanTimingTest", RUNNER)
    return parse_measurement(result, tier, load)


def parse_measurement(result, tier, load):
    prefix = "INSTRUMENTATION_STATUS: legacyTiming="
    # The runner can print its class name on the same line as the first status.
    rows = [line.removeprefix(PACKAGE + ".LegacyScanTimingTest:") for line in result.splitlines()]
    rows = [line[len(prefix):] for line in rows if line.startswith(prefix)]
    if len(rows) != 1 or "OK (1 test)" not in result.splitlines():
        raise RuntimeError(f"Missing or failed timing run for {tier} {load}")
    actual_tier, actual_load, snapshot, init, *samples = rows[0].split()
    signatures, rules = snapshot.split(",")
    if min(int(signatures), int(rules), int(init)) <= 0:
        raise ValueError("Invalid version or initialization time")
    if (tier, load) != (actual_tier, actual_load) or len(samples) != 6:
        raise ValueError("Wrong group or sample count")
    scans = []
    for sample in samples:
        elapsed, timeouts, state = sample.split(",")
        if int(elapsed) <= 0 or int(timeouts) < 0 or state not in ("COMPLETE", "LIMITED", "INCOMPLETE"):
            raise ValueError("Invalid timing sample")
        scans.append((int(elapsed), int(timeouts), state))
    return snapshot, int(init), scans


def summarize(groups):
    print("tier load phase n p50_us p95_us p99_us max_us over timeout_scans incomplete limited spread_us budget_us")
    for (tier, load, phase), batches in sorted(groups.items()):
        size = 5 if phase == "warm" else 1
        if len(batches) != 3 or any(len(batch) != size for batch in batches):
            raise ValueError("Missing process samples")
        rows = [row for batch in batches for row in batch]
        times = sorted(row[0] for row in rows)
        medians = [statistics.median(row[0] for row in batch) for batch in batches]
        spread = max(medians) - min(medians)
        cap = 5000 if phase == "init" else INCREMENT_CAP_US[tier]
        scans = phase in ("cold", "warm")
        print(tier, load, phase, len(times),
              *(times[math.ceil(len(times) * p) - 1] for p in (.50, .95, .99, 1)),
              over_budget(tier, phase, rows),
              sum(row[1] > 0 for row in rows) if scans else "-",
              sum(row[2] == "INCOMPLETE" for row in rows) if scans else "-",
              sum(row[2] == "LIMITED" for row in rows) if scans else "-",
              spread, min(cap, spread) if phase != "combined" else "-")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    args = parser.parse_args()
    snapshots = set()
    groups = defaultdict(list)
    for run in range(3):
        for load in (("idle", "busy") if run % 2 == 0 else ("busy", "idle")):
            for tier in LIMIT_US:
                snapshot, init, samples = measure(args.serial, tier, load)
                snapshots.add(snapshot)
                if len(snapshots) != 1:
                    raise ValueError("Inconsistent snapshot")
                groups[tier, load, "init"].append([(init, 0, None)])
                groups[tier, load, "combined"].append([(init + samples[0][0], 0, None)])
                groups[tier, load, "cold"].append(samples[:1])
                groups[tier, load, "warm"].append(samples[1:])
                print(f"run={run+1} {tier} {load} signatures,rules={snapshot}", flush=True)
    summarize(groups)


if __name__ == "__main__":
    main()
