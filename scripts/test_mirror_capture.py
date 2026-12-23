import contextlib
import io
import subprocess
import unittest
from unittest.mock import Mock, patch

import mirror_capture as m


class CaptureTest(unittest.TestCase):
    def test_explicit_scope_and_selection(self):
        for mode in ("idle", *m.MIRROR):
            with self.assertRaises(m.Stop):
                m.permissions(mode, False, True, True)
        for mode in ("sdk", "present", "uhid", "keyboard_sdk"):
            with self.assertRaises(m.Stop):
                m.permissions(mode, True, True, False)
            with self.assertRaises(m.Stop):
                m.permissions(mode, True, False, True)
        for text in ("", "a offline", "a device\nb device"):
            with self.assertRaises(m.Stop):
                m.select_device(None, text)
        self.assertEqual(m.select_device("b", "a device\nb device"), "b")
        with patch("sys.argv", ["mirror_capture"]), patch.object(m, "query") as query:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(m.main(), 2)
            query.assert_not_called()

    def test_no_media_or_clipboard(self):
        for mode in m.MIRROR:
            args = m.command("fixture", mode)
            self.assertIn("--no-audio", args)
            self.assertIn("--no-clipboard-autosync", args)
            self.assertFalse(any("--record" in arg for arg in args))
            self.assertEqual("--no-control" in args, mode == "readonly")
            if mode == "keyboard_sdk":
                self.assertIn("--keyboard=sdk", args)
                self.assertIn("--mouse=disabled", args)
                self.assertIn("--gamepad=disabled", args)
            elif mode != "readonly":
                self.assertIn("--keyboard=disabled", args)
        with self.assertRaises(m.Stop):
            m.command("fixture", "idle")

    def test_wrong_or_ambiguous_focus_never_starts(self):
        for text in ("", "mCurrentFocus=other", "mCurrentFocus=null",
                     "mCurrentFocus=com.detectany.app/.MainActivity}\nmCurrentFocus=other"):
            s = m.Session("fixture", "readonly")
            s.shell = Mock(return_value=text)
            s.launch = Mock()
            with self.assertRaisesRegex(m.Stop, "focus"):
                s.phase()
            s.launch.assert_not_called()

    def test_timeout_lost_focus_and_cancel_stop_only_owned_process(self):
        for error in (m.Stop("focus"), m.Stop("timeout"), KeyboardInterrupt()):
            s = m.Session("fixture", "readonly")
            s.guard = Mock()
            s.monitor = Mock(side_effect=error)
            child = Mock()
            child.poll.return_value = None
            child.wait.side_effect = [subprocess.TimeoutExpired("child", 2), 0]
            s.launch = lambda: setattr(s, "mirror", child)
            s.clear = Mock(return_value=True)
            with self.assertRaises(type(error)):
                s.phase()
            child.terminate.assert_called_once()
            child.kill.assert_called_once()
            s.clear.assert_called_once()

    def test_preexisting_session_and_failed_cleanup(self):
        s = m.Session("fixture", "readonly")
        s.clear = Mock(return_value=False)
        with patch.object(m.sp, "Popen") as start:
            with self.assertRaisesRegex(m.Stop, "existing"):
                s.run()
            start.assert_not_called()
        with patch.object(m.time, "sleep"), self.assertRaisesRegex(m.Stop, "cleanup"):
            s.ensure_disconnected()

    def test_errors_and_samples_exclude_source(self):
        row = m.sample("n=1 t=102000 end=102005 counts=0,0,0,1,0,0", 100000)
        self.assertEqual((row["t"], row["end"]), (2000, 2005))
        with self.assertRaises(ValueError):
            m.sample("n=1 n=2", 0)
        output = io.StringIO()
        with patch("sys.argv", ["mirror_capture","--allow-page","--allow-mirror"]), \
                patch.object(m, "query", side_effect=OSError("PRIVATE")), contextlib.redirect_stderr(output):
            self.assertEqual(m.main(), 2)
        self.assertNotIn("PRIVATE", output.getvalue())
