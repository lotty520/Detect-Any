from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from plain_batch import (DISPLAY, DEVICES, FIELDS, MATRIX, POLICY, PURPOSE, Scope,
                         journal, schedule)
from plain_preflight import history


def trial():
    return Scope(uuid4(), int(time.time())+900, DEVICES, "a"*64, 18443, 18444, PURPOSE, POLICY,
                 FIELDS, DISPLAY, DISPLAY, 220, 440, ("idle", "busy"), "usb:https://127.0.0.1")


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.scope = trial()
        self.calls = []
        self.closed = 0
        self.revoked = False

    @contextmanager
    def launch(self, first):
        self.identity = first
        try:
            yield self
        finally:
            self.closed += 1

    def ready(self, slot):
        pass

    def matches(self, slot, scope):
        return slot.device == self.identity.device and slot.process == self.identity.process

    def attempt(self, slot, guard):
        self.calls.append(slot)
        self.assertTrue((self.root / self.scope.batch.hex).read_text().splitlines()[-1].startswith("reserved "))
        guard()

    def completed(self):
        self.assertEqual(len(self.calls) % 11, 0)

    def execute(self):
        schedule(self.scope, self.scope, lambda: self.revoked, self.launch, lambda *_: None, directory=self.root)

    def test_historical_only(self):
        totals = history()
        self.assertEqual(8, len(totals))
        self.assertEqual(398484, totals["pixel/idle/warm"][2][1])
        self.assertEqual(262416, totals["redmi/busy/warm"][2][1])

    def test_missing_expired_and_wrong_version(self):
        for change in (None, dict(purpose="legacy-m5"), dict(version="rc2"), dict(total=439),
                       dict(expires=0), dict(fields=()), dict(retain=DISPLAY | {"id"}),
                       dict(devices=("redmi",)), dict(destination="http://localhost")):
            scope = replace(self.scope, **change) if change else None
            with self.assertRaises(ValueError):
                schedule(scope, scope, lambda: False, self.launch, None, directory=self.root)
        self.assertEqual((self.calls, self.closed, list(self.root.iterdir())), ([], 0, []))

    def test_matrix_and_reuse(self):
        self.execute()
        self.assertEqual(tuple(self.calls), MATRIX)
        self.assertEqual(self.closed, 40)
        self.assertRaises(FileExistsError, self.execute)
        self.assertEqual(len(self.calls), 440)

    def test_exclusive_and_no_overdraft(self):
        with self.assertRaises(ValueError):
            with journal(self.root, self.scope.batch) as account:
                self.assertRaises(FileExistsError, self.execute)
                for slot in MATRIX[:220]:
                    account.reserve(slot)
                    account.finish()
                account.reserve(MATRIX[0])
        self.assertRaises(FileExistsError, self.execute)

    def test_drift_disconnect_and_revocation(self):
        with patch.object(self, "matches", side_effect=[True, False]):
            self.assertRaises(ValueError, self.execute)
        self.assertEqual(self.calls, [])
        self.scope = trial()
        with patch.object(self, "attempt", side_effect=ConnectionError()):
            self.assertRaises(ConnectionError, self.execute)
        self.assertTrue((self.root/self.scope.batch.hex).read_text().endswith("aborted 1 0\n"))
        self.assertRaises(FileExistsError, self.execute)
        self.scope = trial()
        with patch.object(self, "ready", side_effect=lambda _: setattr(self, "revoked", True)):
            self.assertRaises(ValueError, self.execute)
        self.assertEqual(self.closed, 3)
