"""Local release checks only consume counters, never full runner diagnostics."""
import unittest
from verify_online_device import local_counts, synthetic_timings


class LocalReceiptTest(unittest.TestCase):
    row = "RC3 L1 coverage=2,2,0,0,0 us=10,20,30,40,50,150,2\n"

    def test_only_allowlisted_counters(self):
        self.assertEqual(([2, 2, 0, 0, 0], [10, 20, 30, 40, 50, 150, 2]),
                         local_counts("unrelated text\n" + self.row + "ignored\n"))

    def test_synthetic_timings_stay_separate_from_local_receipts(self):
        rows = "RC3 L1 bytes=892 transportUs=1\nRC3 L2 bytes=473 transportUs=2"
        self.assertEqual(rows, synthetic_timings(rows + "\n" + self.row))
        self.assertRaises(RuntimeError, synthetic_timings, self.row)
        self.assertRaises(RuntimeError, synthetic_timings, rows * 2)
        previous = rows.replace("RC3", "RC2")
        self.assertEqual(previous, synthetic_timings(previous, "RC2"))
        self.assertRaises(RuntimeError, synthetic_timings, previous)
        self.assertRaises(RuntimeError, synthetic_timings, rows, "RC2")
        self.assertRaises(RuntimeError, synthetic_timings, previous + "\n" + rows)

    def test_rollback_refuses_real_modes_before_device_access(self):
        from verify_online_device import verify
        from pathlib import Path
        for mode in ("local_l1", "local_l2", "benchmark"):
            for candidate in (False, True):
                self.assertRaises(ValueError, verify, "", Path("shark"), candidate, rc2=True, **{mode: True})

    def test_rollback_aborts_before_rc2_if_usb_state_changed(self):
        from verify_online_device import rollback
        from pathlib import Path
        from unittest.mock import patch
        import hashlib
        mappings = iter(["", "UsbFfs tcp:12345 tcp:12345"])

        def adb(command, **kwargs):
            if command[-1] == "get-devpath":
                return "usb:1"
            if command[-1] == "--list":
                return next(mappings)
            if "path" in command:
                return "package:/data/app/com.detectany.app/base.apk"
            if "sha256sum" in command:
                return hashlib.sha256(b"test").hexdigest()
            if "packages" in command:
                return ""
            raise AssertionError("Unexpected device action")

        with patch("verify_online_device.check_candidate"), patch("verify_online_device.verify") as run, \
                patch.object(Path, "read_bytes", return_value=b"test"), patch("subprocess.check_output", adb):
            with self.assertRaisesRegex(RuntimeError, "mappings"):
                rollback("test", Path("shark"))
            run.assert_called_once_with("test", Path("shark"), candidate=True, rc2=False)

    def test_local_modes_reject_non_usb_before_reading_device_fields(self):
        from verify_online_device import verify
        from pathlib import Path
        from unittest.mock import patch
        for tier in ("local_l1", "local_l2"):
            with patch("verify_online_device.check_candidate"), patch(
                    "subprocess.check_output", return_value=b"unknown\n") as adb:
                with self.assertRaisesRegex(RuntimeError, "USB"):
                    verify("test", Path("shark"), **{tier: True})
                self.assertEqual(adb.call_count, 1)
                self.assertEqual(adb.call_args.args[0][-1], "get-devpath")

    def test_reject_missing_duplicate_unbalanced_and_unexpected_values(self):
        for output in ("", self.row * 2, self.row.replace("2,2", "1,2"),
                       self.row.replace("2,2,0", "0,0,4"), self.row.replace("150", "151"),
                       self.row.rstrip() + " extra", self.row.replace("L1", "L2")):
            with self.assertRaises(RuntimeError):
                local_counts(output)

    def test_l2_has_a_separate_denominator_and_no_public_callback_time(self):
        row = "RC3 L2 coverage=4,8,0,0,0 us=10,20,30,40,50,150\n"
        self.assertEqual(([4, 8, 0, 0, 0], [10, 20, 30, 40, 50, 150]), local_counts(row, "L2"))
        for malformed in (row.replace("4,8", "4,9"), row.rstrip() + ",5", self.row):
            with self.assertRaises(RuntimeError):
                local_counts(malformed, "L2")

    def test_trusted_binding_excludes_unapproved_devices_and_unknown_platforms(self):
        from local_l2_profile import profile
        from unittest.mock import patch
        self.assertNotEqual(profile("Pixel 8", 35), profile("23124RN87C", 35))
        self.assertRaises(ValueError, profile, "other", 35)
        self.assertRaises(ValueError, profile, "Pixel 8", 28)
        with patch("local_l2_profile.DIGEST", "changed"):
            self.assertRaises(ValueError, profile, "Pixel 8", 35)

    def test_modes_are_exclusive_before_device_access(self):
        from verify_online_device import verify
        from pathlib import Path
        self.assertRaises(ValueError, verify, "", Path("shark"), True, True)
        self.assertRaises(ValueError, verify, "", Path("shark"), False, True, True)
        self.assertRaises(ValueError, verify, "", Path("other"), False, False, True)
