#!/usr/bin/env python3
"""Offline, session-weighted C12 mirror experiment. Never feeds the product."""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

EVENTS = ("default_add", "default_remove", "default_change",
          "other_add", "other_remove", "other_change")
MIRROR = {"readonly", "sdk", "uhid", "present", "keyboard_sdk"}
MODES = MIRROR | {"idle", "dynamic", "local", "rotation", "refresh", "external", "cast", "self", "other"}
GROUP = ("model", "api", "version", "apk", "tests", "mode")
CHANNELS = ("recording", "input", "pointer", "endpoint", "route", "display", "location")
ALLOWED = set(("VISIBLE NOT_VISIBLE UNKNOWN UNSUPPORTED UNAVAILABLE INSUFFICIENT TRUNCATED "
               "DEFAULT AVAILABLE REMOTE SELECTED SELF OTHER NONE SECONDARY PRESENT CANDIDATE COMPLETE").split())


def require(condition):
    if not condition:
        raise ValueError("invalid trace")


def natural(n, limit=120000):
    return type(n) is int and 0 <= n <= limit


def validate(s):
    require(set(s) == set(GROUP) | {"id", "status", "clocks", "start", "stop", "fps", "samples"})
    require(re.fullmatch("[0-9a-f]{16}", s["id"]) and s["mode"] in MODES)
    require(all(re.fullmatch("[0-9a-f]{64}", s[k]) for k in ("apk", "tests")))
    require(re.fullmatch("[A-Za-z0-9_. -]{1,48}", s["model"]) and natural(s["api"], 99))
    require(re.fullmatch(r"[0-9.]{1,16}", s["version"]))
    require(s["status"] in ("complete", "cancelled", "focus", "failed", "timeout", "cleanup"))
    require(natural(s["start"]) and natural(s["stop"]) and s["start"] < s["stop"])
    require(len(s["clocks"]) == 2)
    for lo, hi in s["clocks"]:
        require(all(type(t) is int and abs(t) <= 5000 for t in (lo, hi)) and lo <= hi)
    require(len(s["fps"]) <= 128 and len(s["samples"]) <= 48)
    for t, fps in s["fps"]:
        require(natural(t) and natural(fps, 1000))
    for row in s["samples"]:
        require(set(row) == set(CHANNELS) | {"n", "t", "end", "mp", "watch", "counts", "downs",
                                              "keys", "events", "displays", "risks", "score"})
        require(all(row[k] in ALLOWED for k in CHANNELS))
        require(row["watch"] in ("OK", "TRUNCATED", "UNAVAILABLE", "INTERRUPTED"))
        require(row["mp"] in ("active", "idle", "unknown"))
        require(row["displays"] == "UNKNOWN" or natural(row["displays"], 32))
        require(len(row["counts"]) == 6 and all(natural(n, 128) for n in row["counts"]))
        require(sum(row["counts"]) <= 128)
        require(len(row["risks"]) == 4 and all(natural(n, 1) for n in row["risks"]))
        for key in ("n", "t", "end", "downs", "keys", "events", "score"):
            require(natural(row[key]))
        require(row["t"] <= row["end"] and row["score"] <= 100)


def intervals(ticks):
    """Never bridge gaps, batches of buffered log lines, zero FPS or reversed clocks."""
    if any(a[0] >= b[0] for a, b in zip(ticks, ticks[1:])):
        return []
    spans = []
    for t, fps in ticks:
        if fps == 0:
            spans.append(None)
        elif not spans or spans[-1] is None or t - spans[-1][1] > 2000:
            spans.append([t, t])
        elif t - spans[-1][1] < 500:
            return []
        else:
            spans[-1][1] = t
    return [span for span in spans if span and span[1] - span[0] >= 5000]


def stable(part):
    return len(part) == 3 and len({(r["location"], r["displays"], r["route"], r["mp"],
                                   r["input"], r["recording"], tuple(r["counts"])) for r in part}) == 1


def window(s):
    # /proc/uptime and elapsedRealtime include sleep. Bracket the offset at both ends.
    (a, b), (c, d) = s["clocks"]
    if max(a, c) > min(b, d):
        return None
    lo, hi = min(a, c), max(b, d)
    rows = s["samples"]
    if not rows or any(r["n"] != i or r["watch"] == "INTERRUPTED" for i, r in enumerate(rows, 1)):
        return None
    for prev, cur in zip(rows, rows[1:]):
        if (cur["t"] <= prev["end"] or cur["downs"] < prev["downs"] or cur["keys"] < prev["keys"]
                or any(x > y for x, y in zip(prev["counts"], cur["counts"]))):
            return None
    before = [r for r in rows if r["end"] + hi < s["start"]]
    after = [r for r in rows if r["t"] + lo > s["stop"]]
    if not stable(before[-3:]) or not stable(after[-3:]):
        return None
    spans = intervals(s["fps"]) if s["mode"] in MIRROR else [(s["start"], s["stop"])]
    for start, stop in sorted(spans, key=lambda p: p[0]-p[1]):
        if start < s["start"] or stop > s["stop"] or stop-start < 5000:
            continue
        inside = [r for r in rows if r["t"]+lo >= start and r["end"]+hi <= stop]
        if len(inside) >= 5:
            return before[-1], inside, after[-1]
    return None


def replay_order(record, confirmed):
    """NM-FR-003: partial listener lifetimes are not independent full-window sessions."""
    require(set(record) == {"order", "trace", "launch", "split"})
    s, order = record["trace"], record["order"]
    validate(s)
    require(s["mode"] == "readonly" and order in ("cold", "recreate"))
    require(natural(record["launch"]) and set(confirmed) <= {s["id"]})
    result = {"id": s["id"], "order": order, "state": "unverified"}
    if not confirmed or s["status"] != "complete":
        return result
    rows = s["samples"]
    cold = order == "cold"
    require(record["split"] == (None if cold else 19))
    parts = [rows] if cold else [rows[:19], rows[19:]]
    require(len(rows) == 48 and all(r["n"] == i for part in parts for i, r in enumerate(part, 1)))
    require(all(a["end"] < b["t"] for a, b in zip(rows, rows[1:])))
    for part in parts:
        require(all(all(x <= y for x, y in zip(a["counts"], b["counts"]))
                    for a, b in zip(part, part[1:])))
    result["state"] = "unaligned"
    (a, b), (c, d) = s["clocks"]
    lo, hi = min(a, c), max(b, d)
    if max(a, c) > min(b, d) or any(r["watch"] != "OK" or r["downs"] or r["keys"] for r in rows):
        return result
    spans = intervals(s["fps"])
    if len(spans) != 1:
        return result
    start, end = spans[0]
    if start < s["start"] or end > s["stop"]:
        return result
    if cold:
        # The starter's video before target launch does not count as target overlap.
        if not start < record["launch"] < rows[0]["t"] + lo:
            return result
    elif not stable([r for r in parts[0] if r["end"] + hi < s["start"]][-3:]):
        return result
    if not stable([r for r in parts[-1] if r["t"] + lo > s["stop"]][-3:]):
        return result
    segments = []
    for part in parts:
        inside = [r for r in part if r["t"] + lo >= start and r["end"] + hi <= end]
        if len(inside) < 5 or inside[-1]["end"] - inside[0]["t"] < 5000:
            return result
        first, last = inside[0]["counts"], inside[-1]["counts"]
        segments.append({"overlap": len(inside), "initial": part[0]["counts"],
                         "untilOverlap": first, "during": [y-x for x, y in zip(first, last)],
                         "afterOverlap": [y-x for x, y in zip(last, part[-1]["counts"])],
                         "total": part[-1]["counts"]})
    return dict(result, state="aligned", segments=segments)


def classify(s, confirmed=False, operated=False):
    """Confirmation is independent operator testimony, separate from candidate evidence."""
    validate(s)
    mode = s["mode"]
    if s["status"] != "complete" or not confirmed:
        return {"state": s["status"] if s["status"] != "complete" else "unverified"}
    if mode in MIRROR and not any(f > 0 and s["start"] <= t <= s["stop"] for t, f in s["fps"]):
        return {"state": "no_video"}
    result = {"state": "unaligned", "video": mode in MIRROR}
    aligned = window(s)
    if aligned is None:
        return result
    pre, rows, post = aligned
    first, last = rows[0], rows[-1]
    result.update(state="aligned", samples=len(rows), system=sorted({r["mp"] for r in rows}),
                  scores=sorted({r["score"] for r in rows}), risks=[max(r["risks"][i] for r in rows) for i in range(4)],
                  endpoint=sorted({r["endpoint"] for r in rows}), devices=sorted({r["input"] for r in rows}))
    if all(r["watch"] == "OK" for r in s["samples"]):
        for phase, left, right in (("connect", pre, first), ("steady", first, last), ("disconnect", last, post)):
            result[phase] = [y-x for x, y in zip(left["counts"], right["counts"])]
    if all(r["recording"] in ("VISIBLE", "NOT_VISIBLE") for r in rows):
        result["recording"] = any(r["recording"] == "VISIBLE" for r in rows)
    if all(r["display"] == "COMPLETE" and r["displays"] != "UNKNOWN" for r in rows):
        result["secondary"] = any(r["displays"] > 0 for r in rows)
    result["delivered"] = last["downs"] - first["downs"]
    result["keys"] = last["keys"] - first["keys"]
    result["presence"] = any(r["input"] == "PRESENT" for r in rows)
    result["removed"] = result["presence"] and post["input"] == "NONE"
    result["inputLimited"] = any(r["input"] not in ("PRESENT", "NONE") for r in rows)
    result["controlValid"] = mode != "present" or (result["presence"] and result["removed"])
    result["operation"] = "unverified"
    if mode == "keyboard_sdk":
        # SS-FR-010: a delivered key is real input but provides no pointer attribution.
        if post["downs"] != pre["downs"]:
            result["operation"] = "mixed_input"
        elif operated and result["keys"] > 0:
            result["operation"] = "positive"
            if not result["inputLimited"] and all(
                    r["pointer"] in ("NONE", "CANDIDATE", "INSUFFICIENT") for r in rows):
                result["unexpectedPointer"] = any(r["pointer"] == "CANDIDATE" for r in rows)
        elif operated:
            result["operation"] = "not_delivered"
        return result
    if mode in ("sdk", "uhid"):
        if operated and result["delivered"] > 0:
            result["operation"] = "positive"
        elif operated:
            result["operation"] = "not_delivered"
    elif (mode == "local" and result["delivered"] > 0) or (
            mode in ("present", "readonly", "dynamic", "idle") and result["controlValid"]
            and post["downs"] == pre["downs"]
            and post["keys"] == pre["keys"]):
        result["operation"] = "negative"
    if result["operation"] in ("positive", "negative"):
        candidates = [r for r in rows if r["downs"] > first["downs"]] if result["delivered"] else rows
        if candidates and not result["inputLimited"] and all(r["pointer"] in ("NONE", "CANDIDATE", "INSUFFICIENT") for r in candidates):
            if result["operation"] == "negative" or all(r["input"] == "PRESENT" and
                    r["pointer"] != "INSUFFICIENT" for r in candidates):
                result["pointer"] = any(r["pointer"] == "CANDIDATE" for r in candidates)
    return result


def metric(positive, negative, key):
    v, o, h = len(positive), sum(key in r for r in positive), sum(bool(r.get(key)) for r in positive)
    n, f = sum(key in r for r in negative), sum(bool(r.get(key)) for r in negative)
    def ratio(a, b):
        return f"{a}/{b}" if b else "unverified"
    return {"V": v, "O": o, "H": h, "N": n, "F": f, "limited": v-o,
            "O/V": ratio(o,v), "H/O": ratio(h,o), "H/V": ratio(h,v), "F/N": ratio(f,n)}


def summarize(sessions, confirmed=(), operated=()):
    groups = defaultdict(dict)
    seen = {}
    for s in sessions:
        validate(s)
        ref = s["id"]
        if ref in seen:
            require(seen[ref] == s)
            continue
        seen[ref] = s
        row = classify(s, ref in confirmed, ref in operated)
        groups[tuple(s[k] for k in GROUP)][ref] = row
    for key, records in groups.items():
        video, controls, tool, legal = [], [], [], []
        for row in records.values():
            if "video" in row:
                if row["video"]:
                    video.append(row)
                elif key[-1] in ("idle", "dynamic", "external", "refresh", "rotation", "local"):
                    controls.append(row)
            if "steady" in row:
                for phase in ("connect", "steady", "disconnect"):
                    prefix = "" if phase == "steady" else phase + "_"
                    row.update({prefix + name: bool(n) for name, n in zip(EVENTS, row[phase])})
            if row.get("operation") == "positive":
                tool.append(row)
            if row.get("operation") == "negative":
                legal.append(row)
        extra = {}
        if key[-1] == "keyboard_sdk":
            extra["pointerControl"] = metric([], tool, "unexpectedPointer")
        yield {**dict(zip(GROUP,key)), **extra, "attempts":len(records), "states":Counter(r["state"] for r in records.values()),
               "records":records, "operation":metric(tool,legal,"pointer"),
               "inputStates":Counter(r.get("operation", "unverified") for r in records.values()),
               "transitions":{phase:{name:metric(video,controls,phase+"_"+name) for name in EVENTS}
                              for phase in ("connect", "disconnect")},
               "channels":{k:metric(video,controls,k) for k in (*EVENTS, "recording", "secondary")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--confirmed", action="append", default=[], help="Independently verified scenario ID")
    parser.add_argument("--operated", action="append", default=[], help="Independently verified input ID")
    parser.add_argument("--order", action="store_true", help="Check one cold-start or recreation trace separately")
    args = parser.parse_args()
    try:
        sessions = [json.loads(path.read_text()) for path in args.files]
        if args.order:
            require(len(sessions) == 1 and not args.operated)
            result = replay_order(sessions[0], args.confirmed)
            print(json.dumps(result, indent=2))
            return int(result["state"] != "aligned")
        ids = {s["id"] for s in sessions}
        require(set(args.operated) <= set(args.confirmed) <= ids)
        reports = list(summarize(sessions, args.confirmed, args.operated))
    except (ValueError, KeyError, TypeError, OSError, AttributeError):
        print("Invalid or conflicting trace", file=sys.stderr)
        return 2
    print(json.dumps(reports, indent=2))
    return int(any(r["state"] != "aligned" for g in reports for r in g["records"].values()))


if __name__ == "__main__":
    sys.exit(main())
