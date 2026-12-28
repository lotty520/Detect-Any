"""Aggregate plain-process observations without retaining frames, identities or decisions."""
from collections import Counter
import json
from pathlib import Path
import re
import sys

from online_bench import ranks
from plain_batch import MATRIX
from plain_preflight import DEVICES, GROUPS, SIZES, SLOTS, check

NAMES = {f"{d}/{g}" for d in DEVICES for g in GROUPS}
CLIENT = ("preflight", "read", "encode", "prepare", "transport", "total")
SERVER = ("tlsHeaders", "decode", "admission", "strategy", "format", "callback", "summary", "audit")
COUNTS = ("attempts", "failed", "timeout", "callbacks", "attributed", "invalid", "uncertain",
          "noDecision", "positive", "clear", "coded", "overLocal", "deadline")
HIST = ("codes", "roles", "coverage")
KEYS = set(COUNTS + HIST + ("clientUs", "serverUs", "bytes"))


def empty():
    return {**dict.fromkeys(COUNTS, 0), **{k: Counter() for k in HIST},
            "clientUs": [], "serverUs": [], "bytes": []}


def vector(row, size):
    check(type(row) in (list, tuple) and len(row) == size)
    check(all(type(n) is int and 0 <= n < 10**12 for n in row))


def label(code, source, grade, flags):
    check(type(code) is int and 100 <= code <= 999 and type(source) is int and source in SLOTS)
    check(grade in ("A","B","C") and re.fullmatch("[01]{6}", flags))
    return f"{code}/{source}/{grade}/{flags}"


def observe(slot, terminal, callback):
    g = empty()
    g["attempts"] = 1
    check(terminal.status in ("ok", "timeout", "failed"))
    if terminal.status != "ok":
        g["failed"] = 1
        g["timeout"] = int(terminal.status == "timeout")
    else:
        t = terminal.times
        vector(t, 6)
        check(t[5] == sum(t[:5]))
        local = sum(t[:4])
        g["overLocal"] = int(local >= 2500000000 if slot.index == 0 else local > 1500000000)
        # The transport enforces its own 5 s budget. T4..T5 also includes summary validation.
        g["deadline"] = int(t[5] >= 7500000000)
        # Round endpoints up once. Keep each decomposed interval additive in microseconds.
        points = [(sum(t[:i])+999)//1000 for i in range(6)]
        g["clientUs"].append([b-a for a,b in zip(points, points[1:])] + [points[-1]])
    if callback is None or callback == "consumed-unverified":
        g["callbacks"] = int(callback is not None)
        g["uncertain"] = int(callback is not None)
        g["invalid"] = 1
        return g
    c = callback
    vector(c.resolved, 12)
    vector(c.statuses, 12)
    vector(c.phases, 8)
    check(type(c.size) is int and 1 <= c.size <= 16384)
    check(type(c.kind) is int and c.kind in range(4) and type(c.verified) is bool)
    check(all(0 <= s <= 4 for s in c.statuses))
    check(all(0 <= a <= b for a,b in zip(c.resolved, SIZES)))
    g["callbacks"] = 1
    g["attributed"] = int(c.verified)
    g[("noDecision","positive","clear","coded")[c.kind]] = 1
    g["bytes"].append(c.size)
    g["serverUs"].append([n//1000 for n in c.phases])
    key = "".join(map(str, c.statuses)) + "/" + ",".join(map(str,c.resolved))
    g["coverage"][key] += 1
    if terminal.status == "ok" and (terminal.resolved != c.resolved or len(c.projection) != 32
                                    or terminal.projection != c.projection):
        g["invalid"] = 1
    if c.verified:
        rows = {label(*r) for r in c.evidence}
        codes = {str(r[0]) for r in c.evidence if r[3][0] == "1"}
        check(bool(codes) == (c.kind in (1,3)))
        g["codes"].update(codes)
        g["roles"].update(rows)
    return g


class Matrix:
    def __init__(self, source, apk, floors):
        check(source in ("synthetic", "device"))
        check(re.fullmatch("[a-f0-9]{64}", apk))
        check((apk == "0"*64) == (source == "synthetic"))
        check(set(floors) == set(DEVICES))
        for floor in floors.values():
            vector(floor, 12)
            check(all(0 < n <= size for n,size in zip(floor, SIZES)))
        self.data = dict(version=1, source=source, apk=apk, floors=floors, groups={}, clean=False, interrupted=None,
                         controls={d:False for d in DEVICES}, reviews={d:{} for d in DEVICES})
        self.count = 0

    def uncertain(self, slot):
        check(self.data["interrupted"] is None)
        self.data["interrupted"] = slot.group

    def accept(self, slot, pair):
        check(self.count < len(MATRIX) and MATRIX[self.count] == slot)
        single = observe(slot, *pair)
        group = self.data["groups"].setdefault(slot.group, empty())
        for k in COUNTS:
            group[k] += single[k]
        for k in HIST:
            group[k].update(single[k])
        for k in ("clientUs","serverUs","bytes"):
            group[k].extend(single[k])
        self.count += 1


def check_coverage(counts, floor):
    sufficient = True
    for key in counts:
        check(re.fullmatch(r"[0-4]{12}/[0-9]{1,2}(,[0-9]{1,2}){11}", key))
        status, resolved = key.split("/")
        for i, text in enumerate(resolved.split(",")):
            n = int(text)
            check(0 <= n <= SIZES[i])
            check((status[i] == "0" and n == SIZES[i]) or
                  (status[i] == "1" and 0 < n < SIZES[i]) or (status[i] in "234" and n == 0))
            if n < floor[i] or (SLOTS[i] in (6,7,9,10) and status[i] != "0"):
                sufficient = False
    return sufficient


def rate(n, d):
    return None if not d else f"{n}/{d}"


def group_result(name, g, floor, reviews):
    check(set(g) == KEYS)
    expected = 10 if name.endswith("/cold") else 100
    check(all(type(g[k]) is int and 0 <= g[k] <= expected for k in COUNTS))
    n, failed, cb = g["attempts"], g["failed"], g["callbacks"]
    valid = cb - g["uncertain"]
    check(g["timeout"] <= failed <= n and 0 <= g["attributed"] <= valid <= cb <= n)
    check(sum(g[k] for k in ("noDecision","positive","clear","coded")) == valid)
    check(len(g["clientUs"]) == n-failed and len(g["serverUs"]) == len(g["bytes"]) == valid)
    for k in HIST:
        check(isinstance(g[k], dict) and all(type(v) is int and 1 <= v <= valid for v in g[k].values()))
    check(sum(g["coverage"].values()) == valid)
    coverage = check_coverage(g["coverage"], floor)
    check(all(type(b) is int and 1 <= b <= 16384 for b in g["bytes"]))
    check(all(re.fullmatch("[1-9][0-9]{2}", k) and v <= g["positive"]+g["coded"]
              for k,v in g["codes"].items()))
    observed = Counter()
    for key, number in g["roles"].items():
        code, source, grade, flags = key.split("/")
        check(key == label(int(code), int(source), grade, flags))
        if flags[0] == "1":
            check(number <= g["codes"].get(code, 0))
            observed[code] += number
    check(set(observed) == set(g["codes"]))
    check(all(observed[k] >= n for k,n in g["codes"].items()))
    check(g["attributed"] != valid or sum(g["codes"].values()) >= g["positive"] + g["coded"])
    metrics = {k:[] for k in CLIENT + SERVER + ("local",)}
    for row in g["clientUs"]:
        vector(row,6)
        check(sum(row[:5]) == row[5])
        for k,v in zip(CLIENT,row):
            metrics[k].append(v)
        metrics["local"].append(sum(row[:4]))
    for row in g["serverUs"]:
        vector(row,8)
        for k,v in zip(SERVER,row):
            metrics[k].append(v)
    warm = name.endswith("/warm")
    local_limit = 1500000 if warm else 2500000
    passed = (n == expected == cb == g["attributed"] and not failed and coverage and
              not any(g[k] for k in ("invalid","uncertain","deadline","overLocal","noDecision")) and
              g["positive"] == (expected if name.startswith("pixel/") else 0) and
              all(reviews.get(k) == "expected" for k in g["roles"]) and
              max(metrics["local"]) <= local_limit and max(metrics["total"]) <= 7500000 and
              (not warm or ranks(metrics["total"])[1] <= 2000000))
    return dict(passed=passed, attempts=n, missing=expected-n, failureRate=rate(failed,n),
                timeouts=g["timeout"], callbackRate=rate(cb,n), attributionRate=rate(g["attributed"],cb),
                outcomes=[g[k] for k in ("noDecision","positive","clear","coded")],
                uncertain=g["uncertain"], coverage=g["coverage"], codes=g["codes"], roles=g["roles"],
                overLocal=g["overLocal"], deadline=g["deadline"], invalid=g["invalid"],
                bytes=ranks(g["bytes"]) if valid else None,
                milliseconds={k:[x/1000 for x in ranks(v)] if v else None for k,v in metrics.items()},
                coldTotalUs=[] if warm else metrics["total"])


def reconcile(ledger, groups):
    """Check every debit/terminal pair against the frozen process order, without opening adb."""
    lines = Path(ledger).read_text(encoding="ascii").splitlines()
    check(len(lines) >= 2 and lines[0] == "started 0 0")
    spent = finished = 0
    by_group = Counter()
    for entry in lines[1:-1]:
        if spent == finished:
            check(spent < len(MATRIX))
            spent += 1
            check(entry == f"reserved {spent} {finished}")
        else:
            finished += 1
            check(entry == f"finished {spent} {finished}")
            by_group[MATRIX[finished - 1].group] += 1
    complete = lines[-1] == f"complete {spent} {finished}"
    check(complete or lines[-1] == f"aborted {spent} {finished}")
    check(not complete or spent == finished == len(MATRIX))
    for name, row in groups.items():
        if row["attempts"] is None:
            # The peer may have returned just before validation of its reply failed.
            check(not complete and spent > 0 and MATRIX[spent - 1].group == name)
            check(row["knownAttempts"] == by_group[name] - int(spent == finished))
        else:
            check(row["attempts"] == by_group[name])
    return dict(complete=complete, reserved=spent, finished=finished,
                byDevice={d:sum(slot.device == d for slot in MATRIX[:spent]) for d in DEVICES})


def review(data, ledger=None):
    check(set(data) == {"version","source","apk","floors","groups","clean","controls","reviews","interrupted"})
    check(data["interrupted"] is None or data["interrupted"] in NAMES)
    check(data["version"] == 1 and type(data["clean"]) is bool)
    Matrix(data["source"],data["apk"],data["floors"])
    check(set(data["controls"]) == set(data["reviews"]) == set(DEVICES))
    check(set(data["groups"]) <= NAMES)
    groups = {}
    for device in DEVICES:
        check(type(data["controls"][device]) is bool)
        decisions = data["reviews"][device]
        check(isinstance(decisions,dict))
        seen = set()
        for suffix in GROUPS:
            name = f"{device}/{suffix}"
            g = data["groups"].get(name,empty())
            groups[name] = group_result(name,g,data["floors"][device],decisions)
            if name == data["interrupted"]:
                row = groups[name]
                row.update(passed=False, knownAttempts=g["attempts"], attempts=None,
                           upperBound=g["attempts"]+1, missing=None, failureRate=None,
                           callbackRate=None, attributionRate=None)
            seen.update(g["roles"])
        check(set(decisions) <= seen and all(v in ("expected","false-positive","unknown")
                                             for v in decisions.values()))
    check(ledger is None or data["source"] == "device")
    accounting = reconcile(ledger, groups) if ledger is not None else None
    executed = (data["interrupted"] is None and all(g["missing"] == 0 for g in groups.values())
                and (data["source"] == "synthetic" or bool(accounting and accounting["complete"])))
    passed = executed and data["clean"] and all(data["controls"].values()) and all(g["passed"] for g in groups.values())
    return dict(source=data["source"],passed=passed,publicL2=False,groups=groups,
                executionComplete=executed,accounting=accounting,
                controls=data["controls"],clean=data["clean"],reviews=data["reviews"])


def unique(pairs):
    obj = dict(pairs)
    check(len(pairs) == len(obj))
    return obj


def main(path, ledger=None):
    try:
        result = review(json.loads(Path(path).read_bytes(),object_pairs_hook=unique), ledger)
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError):
        print("Invalid or incomplete L2 counters")
        return 2
    print(json.dumps(result,sort_keys=True,ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[2] == "--ledger":
        sys.exit(main(sys.argv[1], sys.argv[3]))
    sys.exit(main(sys.argv[1]) if len(sys.argv)==2 else 2)
