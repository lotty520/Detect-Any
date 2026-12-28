import unittest
from unittest.mock import Mock

from l2_audit_batch import Stopped, FIELDS, Permit, Scope, GROUPS, MODES
from l2_audit_usb import BATCH, EXPIRY, PACKAGE, aggregate, installed, mapping


class UsbTest(unittest.TestCase):
    def setUp(self):
        self.permit = Permit(BATCH, Scope(), EXPIRY, 6, FIELDS, FIELDS)
        self.attempts = [(group, mode, "ok") for group in GROUPS for mode in MODES]
        self.row = "31" + "0"*12 + " 405,11,B110010"

    def test_timeout_and_same_code(self):
        self.attempts[1] = ("runner", "warm", "timeout")
        both = self.row + " 405,6,C101000"
        result = aggregate(self.attempts, [both]*3 + ["21" + "1"*12]*3, self.permit)
        warm = result["runner/warm"]
        self.assertEqual({405: 2}, warm["codeRounds"])
        self.assertEqual(2, len(warm["details"]))
        self.assertEqual("1/2", warm["failures"])
        self.assertEqual("2/2", warm["callbacks"])
        self.assertEqual("2/2", warm["attributed"])
        self.assertNotIn("details", result["plain/first"])

    def test_no_raw_reply_or_unknown_source(self):
        for bad in (self.row + " PRIVATE_MARKER", self.row.replace(",11,", ",5,"), "invalid", "-"):
            with self.assertRaises(Stopped) as error:
                aggregate(self.attempts, [bad] + [self.row]*5, self.permit)
            self.assertNotIn("PRIVATE_MARKER", str(error.exception))

    def test_mapping_and_package_checks(self):
        adb = Mock(side_effect=["package:" + PACKAGE, "", "", "usb tcp:10011 tcp:10011",
                                "usb tcp:10011 tcp:10011", "usb tcp:10011 tcp:10011", "", ""])
        self.assertTrue(installed(adb))
        self.assertFalse(installed(adb))
        with self.assertRaises(InterruptedError):
            with mapping(adb, 10011) as present:
                self.assertTrue(present())
                raise InterruptedError()
        self.assertIn(unittest.mock.call("reverse", "--remove", "tcp:10011"), adb.call_args_list)
