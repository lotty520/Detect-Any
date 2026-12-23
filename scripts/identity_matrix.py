"""Offline RI-FR-003 counters. Pass one pre-grouped, redacted cohort at a time."""
from dataclasses import dataclass
import re
from typing import Optional


DIRECTIONS = ("process", "component", "loader", "native")


def build_status(entry_verified, expected_marker, observed_markers):
    """Target labels are captured from the running page, never from the launcher APK."""
    pattern = r"RI[A-Z0-9]{6,14} · Facts [0-9]+[.][0-9]+ · Rules [0-9]+"
    if not re.fullmatch(pattern, expected_marker):
        raise ValueError("invalid expected build label")
    if not entry_verified:
        return "UNVERIFIED_ENTRY"
    if len(observed_markers) != 1 or not re.fullmatch(pattern, observed_markers[0]):
        return "UNVERIFIED_BUILD"
    return "CURRENT" if observed_markers[0] == expected_marker else "STALE_BUILD"


@dataclass(frozen=True)
class Trial:
    # A confirmed launch remains valid even if every observation timed out.
    entry_and_build_confirmed: bool
    available: frozenset = frozenset()
    full: frozenset = frozenset()
    known: frozenset = frozenset()
    difference: frozenset = frozenset()
    legacy: Optional[bool] = None


def summarize(trials):
    """Four cells in order both, legacy only, candidate only, neither."""
    rows = [r for r in trials if r.entry_and_build_confirmed]
    n = len(rows)
    for r in rows:
        if not (r.difference <= r.full <= r.available <= set(DIRECTIONS)
                and r.known <= r.available and r.difference <= r.known):
            raise ValueError("invalid observation combination")

    def ratio(count, total):
        return (count, total) if total else None

    result = dict(attempts=len(trials), invalid=len(trials)-n, confirmed=n,
                  legacy=ratio(sum(r.legacy is True for r in rows), n),
                  missing_legacy=sum(r.legacy is None for r in rows))
    for key in (*DIRECTIONS, "union"):
        cells = [0] * 4
        for r in rows:
            hit = bool(r.difference) if key == "union" else key in r.difference
            cells[2 * (r.legacy is not True) + int(not hit)] += 1
        item = dict(four=cells, difference=ratio(cells[0]+cells[2], n))
        if key != "union":
            available = sum(key in r.available for r in rows)
            item.update(available=ratio(available, n), full=ratio(sum(key in r.full for r in rows), n),
                        recognized=ratio(sum(key in r.known for r in rows), available))
        result[key] = item
    return result
