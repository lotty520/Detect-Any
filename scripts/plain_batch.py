"""Shared accounting for the ordinary-process L2 matrix. No device discovery on import."""
from contextlib import contextmanager
from dataclasses import dataclass
import os
import time
from uuid import UUID

from plain_preflight import DEVICES, POLICY, SLOTS, ROOT, check

STATE = ROOT / ".gradle/plain-l2-ledgers"
PURPOSE = "ordinary-activity-l2-2601"
DISPLAY = frozenset({"timings", "size", "counts", "coverage", "code", "source", "grade", "roles",
                     "verdict", "artifact"})
FIELDS = ("2601-minimal-v26-passive", SLOTS)


@dataclass(frozen=True)
class Scope:
    batch: UUID
    expires: int
    devices: tuple
    apk: str
    port: int
    control: int
    purpose: str
    version: str
    fields: tuple
    view: frozenset
    retain: frozenset
    per_device: int
    total: int
    loads: tuple
    destination: str


def validate(scope, expected, revoked):
    """Expected comes from the separately reviewed run, never the command line or a report."""
    check(type(scope) is Scope and scope == expected and not revoked())
    check(type(scope.batch) is UUID and scope.batch.version == 4)
    check(type(scope.expires) is int and time.time() < scope.expires)
    check(scope.purpose == PURPOSE and scope.version == POLICY and scope.fields == FIELDS)
    check(scope.loads == ("idle", "busy") and scope.destination == "usb:https://127.0.0.1")
    check(scope.devices == DEVICES and scope.per_device == 220 and scope.total == 440)
    check(scope.retain == DISPLAY and scope.view == DISPLAY)
    check(type(scope.apk) is str and len(scope.apk) == 64 and all(c in "0123456789abcdef" for c in scope.apk))
    check(scope.control != scope.port and all(type(p) is int and 1024 <= p <= 65535
                                            for p in (scope.port, scope.control)))


@dataclass(frozen=True)
class Slot:
    device: str
    process: int
    index: int

    @property
    def busy(self):
        return self.process % 2 == 1

    @property
    def group(self):
        return "/".join((self.device, "busy" if self.busy else "idle", "warm" if self.index else "cold"))


MATRIX = tuple(Slot(d, p, i) for d in DEVICES for p in range(20) for i in range(11))


class Accounting:
    def __init__(self, stream):
        self.stream = stream
        self.spent = 0
        self.finished = 0

    def event(self, name):
        self.stream.write(f"{name} {self.spent} {self.finished}\n")
        self.stream.flush()
        os.fsync(self.stream.fileno())

    def reserve(self, slot):
        check(self.finished == self.spent < len(MATRIX) and MATRIX[self.spent] == slot)
        self.spent += 1
        self.event("reserved")

    def finish(self):
        check(self.finished + 1 == self.spent)
        self.finished += 1
        self.event("finished")


@contextmanager
def journal(directory, batch):
    check(type(batch) is UUID)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not directory.is_symlink())
    fd = os.open(directory / batch.hex, os.O_EXCL | os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as log:
        count = Accounting(log)
        count.event("started")
        parent = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        try:
            yield count
            check(count.finished == 440)
            count.event("complete")
        except BaseException:
            count.event("aborted")
            raise


def schedule(scope, expected, revoked, launch, receive, *, directory=STATE, uncertain=None):
    validate(scope, expected, revoked)
    with journal(directory, scope.batch) as count:
        processes = set()
        for first in MATRIX[::11]:
            validate(scope, expected, revoked)
            with launch(first) as peer:
                check(peer.identity not in processes)
                processes.add(peer.identity)
                for index in range(11):
                    slot = Slot(first.device, first.process, index)

                    def guard():
                        validate(scope, expected, revoked)
                        check(peer.matches(slot, scope))

                    guard()
                    peer.ready(slot)
                    guard()
                    count.reserve(slot)
                    guard()
                    try:
                        reply = peer.attempt(slot, guard)
                        count.finish()
                        receive(slot, reply)
                    except BaseException:
                        if uncertain is not None:
                            uncertain(slot)
                        raise
                    guard()
                peer.completed()
