"""Read-only D5 audit. This module has no device or network entry point."""
import hashlib
import json
from pathlib import Path

from online_bench import group_rows


ARCHIVE = Path(__file__).resolve().parents[1] / "openspec/changes/archive/2026-12-28-verify-online-collection-release"
PINS = {
    "L1": ("b2da330be154cf5b542bc23037e47f5a9d403f1dc2b4319860a6305ec785fbb1",
           "8a0dbe97ca06ecb48d7e7060c29b41efc50254ba751c8ced6d5b7dfab17e3546"),
    "L2": ("c55f05a2f18d432df315d32484745b61c57bf3c7c7ec7c4bacc4bf2c1757feb0",
           "e4ae1695c1dc8f18fe948c55bfe5a869571d1b4862fcb3fc6f6c88c2296fd060")
}
GROUPS = ("idle/cold", "idle/warm", "busy/cold", "busy/warm")


def require(ok):
    if not ok:
        raise ValueError("Invalid audit counts or lineage")


def fraction(n, d):
    return None if n is None or not d else f"{n}/{d}"


def summarize(attempts, failed, counts, attributed):
    """A client timeout can coexist with server consumption. Missing attribution is unknown."""
    require(len(counts) == 4 and all(type(n) is int and n >= 0 for n in counts))
    callbacks = sum(counts)
    require(type(attempts) is int and type(failed) is int and 0 <= failed <= attempts)
    require(attempts - failed <= callbacks <= attempts)
    require(attributed is None or type(attributed) is int and 0 <= attributed <= callbacks)
    return dict(attempts=attempts, failures=fraction(failed, attempts),
                callbacks=fraction(callbacks, attempts), attributed=fraction(attributed, callbacks),
                outcomes=[fraction(n, callbacks) for n in counts])


def audit_groups(groups):
    checked = {}
    for name, rows, counts in groups:
        require(name in GROUPS and name not in checked)
        require(len(rows) == (10 if name.endswith("/cold") else 100))
        for row in rows:
            require(("us" in row) != ("failure" in row))
            require("serverUs" in row or "failure" in row)
        summary = summarize(len(rows), sum("failure" in r for r in rows), counts, None)
        require(sum(counts) == sum("serverUs" in r for r in rows))
        checked[name] = summary
    require(set(checked) == set(GROUPS))
    return checked


def history(level, archive=ARCHIVE):
    digest, harness = PINS[level]
    data = (archive / f"d5-redmi-{level}.json").read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest)
    record = json.loads(data)
    require(record["harness"] == harness and len(record["checks"]) == 4)
    return audit_groups((name, group_rows(record["rows"], i), record["checks"][i])
                        for i, name in enumerate(GROUPS))


def report():
    notes = (ARCHIVE / "verification.md").read_text()
    # Match the original interruption, credential limit and unknown delivery in the archived notes.
    require("\u4e24\u53f0 L2 \u9996\u6279\u5747\u5728\u7b2c\u4e00\u4e2a\u8fdb\u7a0b\u4e2d\u6b62" in notes and "\u6bcf\u53f0\u6700\u5927\u53d1\u653e 11 \u4e2a\u51ed\u636e" in notes
            and "\u5b9e\u9645\u9001\u8fbe\u6570\u672a\u77e5" in notes)
    return dict(complete={tier: history(tier) for tier in PINS},
                interruptedL2=dict(processes=1, upperBound=11, attempts=None, delivered=None))


if __name__ == "__main__":
    print(json.dumps(report(), sort_keys=True))
