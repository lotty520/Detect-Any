import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import tp_certify as tp
from verify_c5 import baseline


class BaselineTest(unittest.TestCase):
    def test_device_and_profile(self):
        rows = ["app.one(B)", "app.two(C)", "app.three(C)", "other(A)"]
        with tempfile.TemporaryDirectory() as d, patch.object(tp, "PROFILE_DIR", Path(d)):
            path = Path(d) / "fixture.json"
            self.assertRaises(tp.InputError, baseline, "fixture", "Pixel 8")
            for items in [rows[:2], rows + ["app.four(C)"], rows + ["app.two(B)"], rows + ["bad"]]:
                path.write_text(json.dumps(dict(model="Pixel 8", mustHit=items, minScore=0, mustConclusive=True)))
                self.assertRaises(tp.InputError, baseline, "fixture", "Pixel 8")
            path.write_text(json.dumps(dict(model="Pixel 8", serial="fixture", mustHit=rows,
                                            minScore=0, mustConclusive=True)))
            self.assertEqual(b"app.one:B,app.two:C,app.three:C", baseline("fixture", "Pixel 8"))
            self.assertRaises(tp.InputError, baseline, "fixture", "other")
            path.rename(Path(d) / "Pixel 8.json")
            self.assertRaises(tp.InputError, baseline, "other", "Pixel 8")

    def test_runner_cannot_pass_on_exit_code_or_empty_control(self):
        from verify_c5 import check_result
        expected = b"matched=3 expected=3"
        output = b"INSTRUMENTATION_STATUS: localCoverage=" + expected + b"\nOK (1 test)\nINSTRUMENTATION_CODE: -1\n"
        check_result(output, expected)
        for malformed in (output * 2, output.replace(expected, b"empty queries=0 content=0"),
                          output.replace(b"OK (1 test)", b""), output.replace(b"-1", b"0"), b""):
            self.assertRaises(tp.InputError, check_result, malformed, expected)
