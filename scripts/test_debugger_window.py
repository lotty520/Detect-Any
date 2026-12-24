"""Host checks for the isolated test driver. Never contacts a device."""

import contextlib
import hashlib
import io
import os
import unittest
from unittest import mock

import debugger_window as window

_BASE = "first 36 arm64-v8a worker 3 OK true false absent 0 0 0 30"
_TRACKED = _BASE.replace("absent 0 0 0", "present 1 6 1")


class SampleTest(unittest.TestCase):

    def test_managed_and_native_are_independent(self):
        for managed in (False, True):
            for native in (False, True):
                line = _TRACKED if native else _BASE
                if managed:
                    line = line.replace("false", "true")
                row = tuple(line.split())
                window._check(row, managed, native)
                with self.assertRaises(window.WindowError):
                    window._check(row, not managed, native)
                with self.assertRaises(window.WindowError):
                    window._check(row, managed, not native)

    def test_unavailable_or_inconsistent_report_fails(self):
        for field, value in (
                (5, "BLOCKED"), (6, "unknown"), (7, "unknown"),
                (8, "unknown"), (9, "0"), (10, "0"), (11, "0")):
            row = _TRACKED.split()
            row[field] = value
            with self.subTest(field=field):
                with self.assertRaises(window.WindowError):
                    window._check(tuple(row), False, True)
        # Additional unrelated findings do not get a fabricated fixed score.
        row = _TRACKED.replace("1 6 1", "1 12 2")
        window._check(tuple(row.split()), False, True)

    def test_only_bounded_phase_matched_output_is_printed(self):
        source = mock.Mock()
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            for bad in (_BASE + " raw-id", _BASE.replace("first", "second"),
                        _BASE.replace("worker", "main"), "private-raw"):
                source.next_line.return_value = bad
                with self.assertRaises(window.WindowError):
                    window._window(source, "first", "worker")
            source.next_line.return_value = _BASE
            row = window._window(source, "first", "worker")
        self.assertEqual(_BASE + "\n", capture.getvalue())
        self.assertEqual(tuple(_BASE.split()), row)

    def test_stream_timeout_and_eof_do_not_echo_input(self):
        source = window._Output(mock.Mock(stdout=io.StringIO("private\n")))
        with self.assertRaisesRegex(window.WindowError, "^Missing OK$"):
            source.next_line("OK")
        with self.assertRaisesRegex(window.WindowError, "^Timed out"):
            source.next_line("OK", 0)


class ScopeTest(unittest.TestCase):

    def test_no_target_or_extra_target_never_runs_adb(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(window, "_adb") as adb, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            for args in (["managed", "worker"], ["native", "main", "extra"],
                         ["managed", "other"], ["other", "main"]):
                self.assertEqual(1, window.main(args))
        adb.assert_not_called()
        self.assertNotIn("extra", stderr.getvalue())

    def test_refuses_mismatch_busy_package_and_malformed_path(self):
        location = "package:/data/app/test/base.apk"
        digest = hashlib.sha256(b"fixture").hexdigest()
        for replies in ([location, "bad"], [location, digest, "0"],
                        [location + "\nraw"], ["package:/tmp/;command"]):
            with mock.patch.dict(os.environ, {"ANDROID_SERIAL": "test"}), \
                    mock.patch.object(window, "_APK") as apk, \
                    mock.patch.object(window, "_adb", side_effect=replies):
                apk.read_bytes.return_value = b"fixture"
                with self.assertRaises(window.WindowError):
                    window._verify_installation()

    def test_rejects_missing_or_ambiguous_test_process(self):
        for value in ("", "0", "123 456", "12\n34", "1;command"):
            with mock.patch.object(window, "_adb", return_value=value):
                with self.assertRaises(window.WindowError):
                    window._pid()

    def test_forward_cleanup_only_for_allocated_port_on_failure(self):
        with mock.patch.object(window, "_adb", return_value="4321") as adb:
            with self.assertRaises(window.WindowError):
                with contextlib.ExitStack() as stack:
                    window._forward(stack, "test")
                    raise window.WindowError("aborted")
        self.assertEqual([
            mock.call("forward", "tcp:0", "test"),
            mock.call("forward", "--remove", "tcp:4321"),
        ], adb.call_args_list)

    def test_orphan_cleanup_requires_uid_name_socket_and_target(self):
        server = mock.Mock()
        server.poll.return_value = None
        command = "lldb-test gdbserver fixture --attach 21"
        listing = "\n".join([
            "UID PID ARGS", "10002 41 " + command,
            "10001 42 " + command.replace("lldb-test", "lldb-other"),
            "10001 43 " + command.replace("fixture", "other"),
            "10001 44 " + command.replace("21", "22"),
            "10001 45 " + command,
        ])
        replies = ["10001", listing, ""]
        with mock.patch.object(window, "_adb", side_effect=replies) as adb:
            window._release_helper(server, "cache/lldb-test", "fixture", "21")
        prefix = ("shell", "run-as", window._PACKAGE)
        self.assertEqual([
            mock.call(*prefix, "id", "-u"),
            mock.call(*prefix, "ps", "-u", "10001", "-o", "UID,PID,ARGS"),
            mock.call(*prefix, "kill", "-TERM", "45"),
        ], adb.call_args_list)
        server.wait.assert_called_once_with(timeout=5)


if __name__ == "__main__":
    unittest.main()
