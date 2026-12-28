"""Batch accounting and offline rehearsal. No device or network operations."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
import os
import time
from uuid import UUID

from l2_risk_audit import summarize


SOURCES = (1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 100)
GROUPS = ("runner", "plain")
MODES = ("first", "warm", "warm")
DETAIL = frozenset({"code", "source", "grade", "roles"})
FIELDS = DETAIL | {"counts"}
OUTCOMES = ("no_decision", "positive", "clear", "coded")


@dataclass(frozen=True)
class Scope:
    purpose: str = "redmi-l2-synthetic-rehearsal"
    model: str = "23124RN87C"
    destination: str = "usb:https://127.0.0.1:8443"
    plan: int = 2601
    fields: str = "2601-minimal-local"
    groups: tuple = GROUPS
    modes: tuple = MODES


@dataclass(frozen=True)
class Permit:
    batch: UUID
    scope: Scope
    expires: int
    limit: int
    view: frozenset
    retain: frozenset


@dataclass(frozen=True)
class Reply:
    terminal: str
    callback: str | None = None
    verified: bool = False
    rows: tuple = ()  # Only the projection allowed for viewing, excluding rule ids.


class Stopped(RuntimeError):
    pass


def require(ok):
    if not ok:
        raise Stopped("Rehearsal stopped")


def authorize(permit, batch, scope):
    require(type(permit) is Permit and type(batch) is UUID and permit.batch == batch)
    require(permit.scope == scope == Scope())
    require(type(permit.limit) is int and permit.limit == len(GROUPS) * len(MODES))
    require(type(permit.expires) is int and time.time() < permit.expires)
    require(type(permit.view) is frozenset and type(permit.retain) is frozenset)
    require({"counts"} <= permit.retain <= permit.view <= FIELDS)


def validate(row, view):
    require(type(row) is dict and row.keys() == view - {"counts"})
    if "code" in row:
        require(type(row["code"]) is int and 100 <= row["code"] <= 999)
    if "source" in row:
        require(type(row["source"]) is int and row["source"] in SOURCES)
    if "grade" in row:
        require(type(row["grade"]) is str and row["grade"] in ("A", "B", "C"))
    if "roles" in row:
        flags = row["roles"]
        require(type(flags) is tuple and len(flags) == 6 and all(type(v) is bool for v in flags))


class Group:
    def __init__(self):
        self.attempts = self.failures = self.verified = 0
        self.outcomes = [0] * len(OUTCOMES)
        self.details = Counter()
        self.codes = Counter()

    def add(self, reply, permit):
        require(type(reply) is Reply and reply.terminal in ("ok", "timeout", "failed"))
        require(type(reply.verified) is bool and type(reply.rows) is tuple)
        require(reply.callback in OUTCOMES or
                (reply.callback is None and reply.terminal != "ok" and not reply.verified))
        require(not reply.rows or (reply.verified and reply.callback in ("positive", "coded")
                                   and permit.view & DETAIL))
        if reply.verified and reply.callback == "coded" and permit.view & DETAIL:
            require(reply.rows)
        self.attempts += 1
        self.failures += int(reply.terminal != "ok")
        self.verified += int(reply.verified)
        if reply.callback is not None:
            self.outcomes[OUTCOMES.index(reply.callback)] += 1
        for row in reply.rows:
            validate(row, permit.view)
        if "code" in permit.retain:
            self.codes.update({row["code"] for row in reply.rows})
        keys = sorted(permit.retain & DETAIL)
        if keys:
            self.details.update({tuple((key, row[key]) for key in keys) for row in reply.rows})

    def summary(self):
        result = summarize(self.attempts, self.failures, self.outcomes, self.verified)
        if self.codes:
            result["codeRounds"] = dict(self.codes)
        if self.details:
            result["details"] = [dict(key, rounds=n) for key, n in sorted(self.details.items())]
        return result


def persist(log, state, count):
    log.write(f"{state} {count}\n")
    log.flush()
    os.fsync(log.fileno())


@contextmanager
def ledger(directory, batch):
    """Exclusive, write-ahead accounting. Never infer delivery from a reservation."""
    require(type(batch) is UUID)
    try:
        fd = os.open(directory / batch.hex, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        raise Stopped("Batch unavailable") from None
    with os.fdopen(fd, "w", encoding="ascii") as log:
        count = 0
        def reserve():
            nonlocal count
            require(count < 6)
            count += 1
            persist(log, "reserved", count)
            return count

        def finished():
            persist(log, "finished", count)

        try:
            persist(log, "started", count)
            parent = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            yield reserve, finished
            require(count == 6)
            persist(log, "complete", count)
        except BaseException:
            persist(log, "aborted", count)
            raise


def simulate(directory, batch, scope, permit, mock):
    authorize(permit, batch, scope)
    groups = {}
    try:
        with ledger(directory, batch) as (reserve, finished):
            for group in GROUPS:
                authorize(permit, batch, scope)
                with mock(group) as session:
                    for mode in MODES:
                        authorize(permit, batch, scope)
                        reserve()
                        reply = session.attempt(mode)
                        authorize(permit, batch, scope)
                        groups.setdefault((group, mode), Group()).add(reply, permit)
                        finished()
            return {f"{group}/{mode}": value.summary() for (group, mode), value in groups.items()}
    except (Exception, KeyboardInterrupt):
        raise Stopped("Batch aborted") from None
