import contextlib
import io
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

from l2_audit_batch import FIELDS, Permit, Reply, Scope, Stopped, simulate


class RehearsalTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.batch = uuid4()
        self.ledger = self.root / self.batch.hex
        self.scope = Scope()
        self.permit = Permit(self.batch, self.scope, int(time.time()) + 120, 6, FIELDS,
                             frozenset({"counts"}))
        self.calls = []
        self.closed = []
        self.reply = Reply("ok", "clear", True)

    @contextlib.contextmanager
    def mock(self, group):
        self.group = group
        try:
            yield self
        finally:
            self.closed.append(group)

    def attempt(self, mode):
        self.calls.append((self.group, mode))
        self.assertEqual(f"reserved {len(self.calls)}", self.ledger.read_text().splitlines()[-1])
        if isinstance(self.reply, BaseException):
            raise self.reply
        return self.reply

    def execute(self):
        return simulate(self.root, self.batch, self.scope, self.permit, self.mock)

    def test_schedule_and_consumed_timeout(self):
        self.reply = Reply("timeout", "coded", True, (
            dict(code=603, source=2, grade="C", roles=(True, True, False, False, False, False)),
            dict(code=603, source=6, grade="B", roles=(True, False, True, False, False, False))))
        self.permit = replace(self.permit, retain=FIELDS)
        result = self.execute()
        self.assertEqual([(g, m) for g in ("runner", "plain") for m in ("first", "warm", "warm")],
                         self.calls)
        self.assertEqual(self.closed, ["runner", "plain"])
        self.assertEqual(len(result), 4)
        for key, group in result.items():
            n = 1 if key.endswith("first") else 2
            self.assertEqual({603: n}, group["codeRounds"])
            self.assertEqual(len(group["details"]), 2)
            for name in ("failures", "callbacks", "attributed"):
                self.assertEqual(f"{n}/{n}", group[name])
        self.assertEqual(0o600, self.ledger.stat().st_mode & 0o777)
        self.assertEqual("complete 6", self.ledger.read_text().splitlines()[-1])

    def test_no_reuse_concurrently_or_after_completion(self):
        barrier = Barrier(4)
        def launch(_):
            barrier.wait(3)
            try:
                self.execute()
                return True
            except Stopped:
                return False
        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(1, sum(pool.map(launch, range(4))))
        self.assertRaises(Stopped, self.execute)
        self.assertEqual(6, len(self.calls))

    def test_no_permit_or_wrong_scope(self):
        for change in (None, dict(limit=5), dict(batch=uuid4()), dict(expires=0),
                       dict(view=frozenset({"counts"}), retain=FIELDS),
                       dict(retain=FIELDS | {"token"})):
            permit = None if change is None else replace(self.permit, **change)
            self.assertRaises(Stopped, simulate, self.root, self.batch, self.scope, permit, self.mock)
        for change in (dict(destination="https://example.invalid"), dict(model="other"),
                       dict(groups=("plain",)), dict(fields="C5"), dict(plan=1), dict(purpose="5.3")):
            wrong = replace(self.scope, **change)
            for permit in (self.permit, replace(self.permit, scope=wrong)):
                self.assertRaises(Stopped, simulate, self.root, self.batch, wrong, permit, self.mock)
        self.assertFalse(self.calls or self.closed or self.ledger.exists())

    def test_predebit_error_stops_before_dispatch(self):
        with patch("l2_audit_batch.os.fsync", side_effect=[None, None, OSError(), None]):
            self.assertRaises(Stopped, self.execute)
        self.assertFalse(self.calls)
        self.assertEqual(["runner"], self.closed)
        self.assertRaises(Stopped, self.execute)

    def test_cancel_exception_and_privacy_cleanup(self):
        marker = "PRIVATE_MARKER"
        for reply in (KeyboardInterrupt(), RuntimeError(marker),
                      Reply("ok", "coded", True, ({"secret":marker},)),
                      Reply("ok", "coded", True, (dict(code=405, source=11, grade=marker, roles=(True,)*6),))):
            self.setUp()
            self.reply = reply
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                with self.assertRaises(Stopped) as error:
                    self.execute()
            self.assertEqual("aborted 1", self.ledger.read_text().splitlines()[-1])
            self.assertEqual(["runner"], self.closed)
            self.assertNotIn(marker, out.getvalue() + self.ledger.read_text() + str(error.exception))
            self.assertRaises(Stopped, self.execute)
            self.assertEqual(1, len(self.calls))

    def test_view_is_not_retention(self):
        self.reply = Reply("ok", "coded", True,
                           (dict(code=405, source=11, grade="B", roles=(True,)*6),))
        summary = self.execute()
        self.assertNotIn("405", str(summary) + self.ledger.read_text())
        self.assertNotIn("details", str(summary))

    def test_no_callback_and_unbound_are_separate(self):
        self.reply = Reply("failed")
        missing = self.execute()["runner/first"]
        self.assertEqual("0/1", missing["callbacks"])
        self.assertIsNone(missing["attributed"])
        self.setUp()
        self.reply = Reply("ok", "coded", False)
        unbound = self.execute()["runner/first"]
        self.assertEqual("1/1", unbound["callbacks"])
        self.assertEqual("0/1", unbound["attributed"])

    def test_existing_incomplete_file_blocks_restart(self):
        self.ledger.write_text("started 0\nreserved 1\n")
        self.assertRaises(Stopped, self.execute)
        self.assertEqual([], self.calls)
