from pathlib import Path
from unittest.mock import patch, Mock
import contextlib
import io
import unittest

from plain_batch import MATRIX
from plain_device import Peer, Phone, PACKAGE
from plain_host import pair, quiet
from test_plain_batch import trial


class DeviceTest(unittest.TestCase):
    def test_installation_failure_is_redacted(self):
        for raw, kind in [(b"INSTALL_FAILED_USER_RESTRICTED",PermissionError),(b"unknown",OSError)]:
            result = Mock(returncode=1,stdout=b"",stderr=raw+b" PRIVATE_MARKER")
            with patch("plain_host.subprocess.run",return_value=result), self.assertRaises(kind) as error:
                quiet("adb","-s","PRIVATE_MARKER","install","PRIVATE_MARKER")
            self.assertIs(type(error.exception),kind)
            self.assertNotIn("PRIVATE_MARKER",str(error.exception))

    def test_wrong_peer_never_gets_a_permit(self):
        listener, tls = Mock(), Mock()
        scope = trial()
        listener.getsockname.return_value = ("127.0.0.1", scope.control)
        listener.accept.return_value = (contextlib.nullcontext(Mock()), None)
        stream = Mock()
        tls.wrap_socket.return_value = contextlib.nullcontext(stream)
        stream.recv.return_value = b"x"*32
        with self.assertRaises(ValueError):
            with pair((listener, tls), b"y"*32, MATRIX[0], scope):
                self.fail()
        stream.sendall.assert_not_called()

    def test_revoke_before_submission_and_wrong_process(self):
        pipe, shark = Mock(), Mock()
        peer = Peer(pipe, b"session", MATRIX[0], lambda _: True, shark)
        self.assertFalse(peer.matches(MATRIX[11], trial()))
        self.assertFalse(peer.matches(MATRIX[220], trial()))
        pipe.recv.return_value = bytes([50])
        with self.assertRaises(ValueError):
            peer.attempt(MATRIX[0], Mock(side_effect=ValueError()))
        shark.arm.assert_not_called()
        pipe.sendall.assert_called_once_with(bytes([49]))

    def test_reverse_list_blank_lines_and_malformed_rows(self):
        phone = Phone("PRIVATE_MARKER", "pixel", trial())
        with patch.object(phone, "adb", side_effect=[
                b"\n", b"\r\nUsbFfs tcp:5001 tcp:5002\n\n", b"truncated\n"]):
            self.assertEqual(phone.mappings(), [])
            self.assertEqual(phone.mappings(), [("tcp:5001", "tcp:5002")])
            self.assertRaises(ValueError, phone.mappings)

    def test_foreign_mapping_never_removed(self):
        phone = Phone("PRIVATE_MARKER", "pixel", trial())
        pair = ("tcp:12345", "tcp:12345")
        with patch.object(phone, "adb") as adb, patch.object(phone, "mappings", side_effect=[
                [], [pair], [("tcp:12345", "tcp:12346")], []]):
            with self.assertRaises(InterruptedError):
                with phone.map_port(12345):
                    raise InterruptedError()
            adb.assert_called_once_with("reverse", "--no-rebind", *pair)

    def test_disconnect_cleanup_and_package_ownership(self):
        phone = Phone("PRIVATE_MARKER", "redmi", trial())
        original = ("app", "test", [])
        for foreign in (True, False):
            calls = []
            def adb(*args):
                calls.append(args)
                return b"Success"
            output = io.StringIO()
            with patch.object(phone, "baseline", return_value=original), patch.object(phone, "adb", adb), \
                 patch.object(phone, "verify"), patch.object(phone, "installed", return_value=True), \
                 patch.object(phone, "fingerprint", side_effect=[phone.scope.apk,
                    "other" if foreign else phone.scope.apk]), patch("plain_device.digest", return_value=phone.scope.apk), \
                 patch.object(phone, "map_port", side_effect=lambda _: contextlib.nullcontext()), \
                 contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                with self.assertRaises(ConnectionError):
                    with phone.installed_batch(original):
                        raise ConnectionError("PRIVATE_MARKER")
            self.assertEqual(("uninstall", PACKAGE) in calls, not foreign)
            self.assertNotIn("PRIVATE_MARKER", output.getvalue())

    def test_no_observation_before_control(self):
        src = Path("tools/online-host/plain/src/main/java/com/detectany/online/PlainActivity.kt").read_text()
        self.assertLess(src.index("startHandshake()"), src.index("input.readUnsignedByte() != 49"))
        self.assertLess(src.index("input.readUnsignedByte() != 49"), src.index("publicFullReader("))
        self.assertLess(src.index("val start = System.nanoTime()"), src.index("System.loadLibrary("))
        self.assertIn("if (index == 0)", src)
        self.assertEqual(src.count("reader.collect("), 1)
        self.assertEqual(src.count("call.a(budget)"), 1)
        self.assertIn("load?.interrupt()", src)
