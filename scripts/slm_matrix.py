"""SLM-FR-004/005. Offline only. Inputs are anonymous preregistered target slots."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from tp_certify import InputError, load, require

IDS = "device vendor family system kernel ota session scan build test_build db rules revision".split()
CHOICES = {
    "origin": "device synthetic history", "target": "O1 O2 F1", "tier": "L2 L3",
    "template": "absolute relative directory image hybrid unknown",
    "attempt": "main repeat1 repeat2", "os": "stock custom unknown", "variant": "user debug unknown",
    "abi": "arm64 arm32 unknown", "launch": "ordinary instrumented export replay unknown",
    "identity": "app unknown", "grant": "yes no unknown", "exclude": "yes no na unknown",
    "host": "ksu_only apatch both clean unknown", "backend": "overlay directory image other unknown",
    "reference": "verified expired unknown", "provider": "verified unknown na",
    "executor": "verified unknown na", "role": "positive clean unchanged stock debug near rebind directory apex na unknown",
    "report": "valid invalid missing", "pair": "same missing mismatch", "baseline": "approved unknown",
    "cert": "both missing", "error": "none attribution upgrade loss duplicate isolation",
}
CONTEXT = ("origin device vendor family system kernel ota os variant abi build test_build db rules revision "
           "tier launch identity grant exclude host baseline cert").split()
GROUP = [k for k in CONTEXT if k != "device"] + ["target", "backend", "template", "role"]
MISS = "ABSENT HIDDEN WRITABLE OTHER ORIGINAL".split()
UNKNOWN = "CANCELLED VERSION UNAVAILABLE CHANGED LIMIT MALFORMED AMBIGUOUS TYPE ANCHOR RELATIVE FILE_UNKNOWN".split()


def extract_receipts(output, revision):
    """The runner may put a status marker after a progress dot on the same line."""
    require(revision in (1, 2), "revision")
    receipts = {}
    for line in output.splitlines():
        if "slm=" not in line:
            continue
        payload = line.partition("slm=")[2]
        fields = payload.split(" ")
        require(len(fields) == (14 if revision == 1 else 19) and fields[0] == f"SLM{revision}", "marker")
        target = fields[7]
        require(target in (("O1", "O2", "F1") if revision == 1 else ("O1", "O2")), "target")
        require(target not in receipts, "duplicate target")
        require(fields[1] in ("L2", "L3") and fields[2:4] == ["26", "4"], "version")
        validate_payload(payload, revision, None, "unknown")
        require(all(existing.split()[:7] == fields[:7] for existing in receipts.values()), "mixed scan")
        receipts[target] = payload
    return receipts


def check_v2(fields):
    _, _, _, _, reads, stable, approved, target, _, reason, layout, old, ref, link = fields[:14]
    mount, superblock, mode, explicit, proof = fields[14:]
    require(all(x in ("RO", "RW", "UNKNOWN") for x in (mount, superblock)), "mode")
    expected = ("UNKNOWN" if "UNKNOWN" in (mount, superblock) else
                "RO" if "RO" in (mount, superblock) else "RW")
    require(mode == expected and explicit in ("UNKNOWN", "NONE", "UPPER", "WORK", "BOTH"), "flags")
    require(reason not in ("WRITABLE", "ORIGINAL", "ANCHOR", "FILE_UNKNOWN", "OFF"), "legacy")
    require(layout == "OTHER" or reason in ("STRUCTURE", "UNVERIFIED"), "layout")
    require(reason != "UNVERIFIED" or layout in ("OTHER", "HYBRID"), "unverified")
    require(target == "O2" or (layout != "HYBRID" and reason != "UNVERIFIED"), "target")
    if reason == "AMBIGUOUS" and proof == "CONFLICT":
        require(mode == "RO" and explicit == "NONE", "conflict")
    else:
        require(proof == {"STRUCTURE": "VERIFIED", "UNVERIFIED": "UNVERIFIED"}.get(reason, "NONE"), "proof")
    blank = fields[14:18] == ["UNKNOWN"] * 4
    if reason in ("CANCELLED", "CHANGED", "UNAVAILABLE", "VERSION") or (
            blank and reason in ("LIMIT", "MALFORMED", "AMBIGUOUS") and stable == "unchecked" and approved == "false"):
        require(blank and old == ref == "false" and approved == "false" and stable == "unchecked", "failure")
        require(reads != "0" or reason in ("CANCELLED", "UNAVAILABLE", "VERSION"), "no read")
        require(reason != "CHANGED" or reads == "2", "changed")
    else:
        require((reads, stable) in (("1", "unchecked"), ("2", "true")), "window")
    require(reason != "ABSENT" or old == "false", "absent finding")
    require(reason != "AMBIGUOUS" or blank or proof == "CONFLICT", "ambiguity")
    if reason == "LAYERED":
        require(explicit in ("UPPER", "WORK", "BOTH") and mode != "UNKNOWN", "layer")
    elif reason == "NOT_RO":
        require(explicit == "NONE" and mode == "RW", "rw")
    elif reason in ("STRUCTURE", "RELATIVE", "UNVERIFIED") or (reason == "OTHER" and not blank):
        require(explicit == "NONE" and mode == "RO", "readonly")
    elif reason == "LIMIT":
        require(blank or (mode != "UNKNOWN" and explicit != "UNKNOWN"), "limit")
    elif reason != "MALFORMED" and proof != "CONFLICT":
        require(blank, "unexpected flags")


def validate(r):
    require(type(r) is dict and set(r) == set(IDS + list(CHOICES) + ["receipt"]), "fields")
    for key in IDS:
        require(type(r[key]) is int and 1 <= r[key] <= 999999, "id")
    for key, values in CHOICES.items():
        require(r[key] in values.split(), "enum")
    revision = r["revision"]
    require(revision in (1, 2) and (revision == 1 or r["target"] != "F1"), "revision")
    template = r["template"]
    require(revision == 2 or template != "hybrid", "revision")
    require(template == "unknown" or template in {
        "O1": ("absolute",), "O2": ("absolute", "relative", "hybrid"), "F1": ("directory", "image")
    }[r["target"]], "template")
    line = r["receipt"]
    if line is None:
        require(r["report"] != "valid", "missing")
        if revision == 2 and r["report"] == "missing":
            require(r["pair"] == "missing", "missing pair")
        return dict(r, state="missing", link="NONE", original=False, referenced=False, header=())
    require(revision == 1 or r["report"] != "missing", "unexpected receipt")
    payload = validate_payload(line, revision, template, r["baseline"])
    header = payload["header"]
    require(header[1:4] == (r["tier"], str(r["db"]), str(r["rules"])) and payload["target"] == r["target"], "version")
    return dict(r, **payload)


def validate_payload(line, revision, template, baseline):
    require(isinstance(line, str) and len(line) <= 180, "receipt")
    fields = line.split(" ")
    require(len(fields) == (14 if revision == 1 else 19), "size")
    rev, tier, db, rules, reads, stable, approved, target, state, reason, layout, old, ref, link = fields[:14]
    require(rev == f"SLM{revision}", "version")
    if revision == 2:
        check_v2(fields)
    require(reads in ("0", "1", "2") and stable in ("true", "false", "unchecked"), "reads")
    require(all(b in ("true", "false") for b in (old, ref, approved)), "boolean")
    require(approved == "false" or (db, rules) == ("26", "4"), "baseline")
    require(baseline != "approved" or approved == "true", "baseline")
    misses = MISS + (["LAYERED", "NOT_RO"] if revision == 2 else [])
    require(reason in misses + UNKNOWN + ["STRUCTURE", "OFF"] + (["UNVERIFIED"] if revision == 2 else []), "reason")
    expected = "HIT" if reason == "STRUCTURE" else "MISS" if reason in misses else "OFF" if reason == "OFF" else "UNKNOWN"
    require(state == expected and (state not in ("HIT", "MISS") or (reads != "0" and stable != "false")), "state")
    layouts = ["DIRECTORY", "IMAGE"] if target == "F1" else ["ABSOLUTE", "RELATIVE"]
    if revision == 2 and target == "O2":
        layouts.append("HYBRID")
    require(layout in layouts + ["OTHER"] and (state != "HIT" or layout in layouts), "layout")
    require(target != "O1" or layout != "RELATIVE", "partition layout")
    # Raw inline markers have no plan yet. During import keep counterexamples in the
    # registered template, even if the caller attempts to assign an unknown template.
    if layout != "OTHER" and template is not None and (revision == 2 or (state == "HIT" and template != "unknown")):
        require(layout.lower() == template, "unexpected layout")
    require(state not in ("HIT", "MISS") or (stable == "true" if reads == "2" else stable == "unchecked"), "stable")
    require(link in ("NEW", "OVERLAP", "UNKNOWN", "NONE") and (ref == "false" or old == "true"), "link")
    if link != "NONE":
        require(state == "HIT" and target != "F1" and old == "true", "link origin")
        if link != "UNKNOWN":
            require((link == "OVERLAP") == (ref == "true") and approved == "true", "link state")
    else:
        require(state != "HIT" or old == "false" or target == "F1", "missing link")
    return dict(target=target, state=state, reason=reason, layout=layout, link=link, original=old == "true",
                referenced=ref == "true", header=tuple(fields[:7]), flags=tuple(fields[14:]))


def records(rows):
    slots, scans, sessions, attempts, plans = {}, {}, {}, {}, {}
    for raw in rows:
        r = validate(raw)
        session = (r["origin"], r["device"], r["session"], r["tier"], r["revision"])
        ctx = tuple(r[k] for k in CONTEXT)
        require(sessions.setdefault(session, ctx) == ctx, "environment")
        target_plan = tuple(r[k] for k in ("backend", "template", "role"))
        require(plans.setdefault(session + (r["target"],), target_plan) == target_plan, "plan changed")
        attempt = session + (r["attempt"],)
        require(attempts.setdefault(attempt, r["scan"]) == r["scan"], "attempt")
        scan = (r["origin"], r["device"], r["scan"])
        require(scans.setdefault(scan, attempt) == attempt, "scan")
        if r["revision"] == 2 and r["header"]:
            status = (r["report"], r["pair"])
            require(scans.setdefault(scan + ("status",), status) == status, "scan status")
        if r["header"]:
            require(scans.setdefault(scan + ("header",), r["header"]) == r["header"], "receipt context")
        key = attempt + (r["target"],)
        require(slots.setdefault(key, r) == r, "conflict")
    # Check after deduplication so a repeat can arrive before its primary.
    # A missing primary must be an explicit slot, never reconstructed from a repeat.
    for key, row in slots.items():
        if row["revision"] == 2 and row["attempt"] != "main":
            require(key[:-2] + ("main", row["target"]) in slots, "missing primary slot")
    return list(slots.values())


def paired(r):
    return (r["origin"] != "history" and r["baseline"] == "approved" and r["pair"] == "same"
            and r["report"] == "valid" and r["state"] != "OFF" and r["revision"] in (1, 2))


def known(r):
    return (paired(r) and r["reference"] == "verified" and r["role"] not in ("unknown", "na")
            and r["host"] != "unknown" and r["executor"] != "unknown" and r["provider"] != "unknown"
            and (r["role"] != "positive" or (
                r["executor"] == r["provider"] == "verified" and r["host"] != "clean" and
                r["template"] != "unknown" and
                (r["backend"] == r["template"] if r["target"] == "F1" else
                 (r["host"] == "ksu_only" or r["template"] == "hybrid") and r["backend"] == "overlay"))))


def direct(r):
    return (r["origin"] == "device" and r["launch"] == "ordinary" and r["identity"] == "app"
            and "unknown" not in [r[k] for k in ("os", "variant", "abi", "grant", "exclude")])


def ratio(n, d):
    return [n, d] if d else None


def summary(rows):
    main = [r for r in rows if r["attempt"] == "main"]
    positives = [r for r in main if known(r) and r["role"] == "positive"]
    negatives = [r for r in main if known(r) and r["role"] != "positive"
                 and (r["state"] == "HIT" or control_observed(r))]
    ordinary = [r for r in positives if direct(r) and r["grant"] == "no" and r["link"] != "UNKNOWN"]
    events = {
        "hits": lambda r: r["state"] == "HIT", "original": lambda r: r["original"],
        "referenced": lambda r: r["referenced"], "added": lambda r: r["link"] == "NEW",
        "overlap": lambda r: r["link"] == "OVERLAP", "lost": lambda r: r["error"] == "loss",
        "without_original": lambda r: r["state"] == "HIT" and not r["original"],
        "unknown": lambda r: r["state"] == "UNKNOWN" or r["link"] == "UNKNOWN",
    }
    def rates(group):
        return {name: ratio(sum(test(r) for r in group), len(group)) for name, test in events.items()}
    extra = {}
    if rows[0]["revision"] == 2:
        valid = [r for r in main if paired(r)]
        extra["observed"] = rates(valid)
        extra["flags"] = dict(Counter(" ".join(r["flags"]) for r in valid))
    return dict(**extra, devices=len({r["device"] for r in main}), planned=len(main), repeats=len(rows)-len(main),
                slots=sorted([r["device"], r["session"], r["scan"], r["attempt"], r["report"],
                              r.get("reason", "missing"), r["link"]] for r in rows),
                valid=ratio(sum(r["report"] == "valid" for r in main), len(main)),
                invalid=sum(r["report"] == "invalid" for r in main), missing=sum(r["report"] == "missing" for r in main),
                unpaired=sum(not paired(r) for r in main), unknown=sum(r["state"] == "UNKNOWN" for r in main),
                na=sum(r["role"] == "na" and r["reference"] == "verified" for r in main),
                unknown_truth=sum(not known(r) for r in main if r["role"] != "na" or r["reference"] != "verified"),
                positive=rates(positives), ordinary=rates(ordinary),
                negative={name: ratio(sum(r["state"] == "HIT" if name == "false_positive" else r["error"] == name
                                          for r in negatives), len(negatives))
                          for name in ("false_positive", "attribution", "upgrade")})


def control_observed(row):
    if row["state"] != "MISS":
        return False
    if row["revision"] == 1 or row["role"] not in ("near", "stock", "debug"):
        return True
    # ABSENT, HIDDEN and non-overlay OTHER cannot exercise an overlay control.
    # E-076 near matches must reach the lower-layer check, even on a clean device.
    if row["backend"] != "overlay":
        return False
    _, _, effective, explicit, _ = row["flags"]
    if row["role"] == "near":
        return row["reason"] == "OTHER" and effective == "RO" and explicit == "NONE"
    return row["reason"] in ("OTHER", "LAYERED", "NOT_RO") and effective != "UNKNOWN"


def decide(scope, shared):
    # Counterexamples are not partitioned away by device, host, vendor or permission group.
    def reason(r, name):
        return [r["device"], r["session"], r["scan"], r["target"], name]
    errors = [reason(r, "isolation") for r in shared]
    evidence = []
    for r in scope:
        if r["error"] not in ("none", "isolation"):
            errors.append(reason(r, r["error"]))
        if known(r) and r["role"] != "positive" and r["state"] == "HIT":
            errors.append(reason(r, "false_positive"))
        if (known(r) and r["attempt"] == "main" and r["state"] in ("HIT", "MISS")
                and (r["revision"] == 1 or r["link"] != "UNKNOWN")
                and r["identity"] == "app" and r["launch"] in ("ordinary", "instrumented")
                and "unknown" not in [r[k] for k in ("abi", "os", "variant")]):
            evidence.append(r)
    if errors:
        return dict(observation="reject", increment="reject", reasons=sorted(errors))
    controls = {r["role"] for r in evidence if control_observed(r)}
    bind = scope[0]["target"] == "F1"
    required = {"unchanged", "rebind", "directory", "apex"} if bind else {"unchanged", "stock", "debug", "near"}
    gaps = sorted(required - controls)
    clean = [r for r in evidence if r["role"] == "clean" and r["host"] == "clean"]
    if len({r["vendor"] for r in clean}) < 2 or len({r["device"] for r in clean}) < 2:
        gaps.append("clean_vendors")
    if any(r["cert"] != "both" for r in scope):
        gaps.append("cert")
    keys = CONTEXT + ["backend", "template"]
    def environment(r):
        return tuple(r[k] for k in keys)
    hits = [r for r in evidence if direct(r) and r["role"] == "positive" and r["state"] == "HIT"]
    by_environment = defaultdict(set)
    for r in evidence:
        if control_observed(r):
            by_environment[environment(r)].add(r["role"])
    needed = {"unchanged", "rebind"} if bind else {"unchanged"}
    pairs = [r for r in hits if needed.issubset(by_environment[environment(r)])]
    if not pairs:
        gaps.append("ordinary_pair")
    if scope[0]["db"] != 26 or scope[0]["rules"] != 4:
        gaps.append("revision")
    observation = "pending" if gaps else "pass"
    if not any(r["grant"] == "no" and r["link"] == "NEW" for r in pairs):
        gaps.append("ordinary_increment")
    return dict(observation=observation, increment="pending" if gaps else "pass", reasons=gaps)


def assess(rows):
    groups, scopes, isolation = defaultdict(list), defaultdict(list), defaultdict(list)
    data = records(rows)
    require(len({r["revision"] for r in data}) <= 1, "mixed revisions")
    for r in data:
        groups[tuple(r[k] for k in GROUP)].append(r)
        if r["origin"] != "device":
            continue
        scope = (r["revision"], r["build"], r["test_build"], r["db"], r["rules"])
        scopes[scope + (r["target"], r["tier"], r["template"])].append(r)
        if r["error"] == "isolation":
            isolation[scope].append(r)
    main = [r for r in data if r["attempt"] == "main"]
    return dict(main_scans=len({(r["origin"], r["device"], r["scan"]) for r in main}), targets=len(main),
                groups=[dict(group=dict(zip(GROUP, key)), **summary(group)) for key, group in sorted(groups.items())],
                decisions=[dict(scope=key, **decide(group, isolation[key[:5]])) for key, group in sorted(scopes.items())])


def read(path):
    data = load(Path(path))
    require(set(data) in ({"slm1"}, {"slm2"}), "batch")
    key, = data
    rows = data[key]
    require(type(rows) is list and rows and all(type(r) is dict and r.get("revision") == int(key[-1])
                                               for r in rows), "batch revision")
    return rows


def main(args):
    try:
        require(args, "input")
        print(json.dumps(assess([r for path in args for r in read(path)]), sort_keys=True))
        return 0
    except InputError:
        print("invalid or conflicting SLM input", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
