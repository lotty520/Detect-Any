"""Host-only checks for the device coverage summary."""
import io
import unittest
from contextlib import redirect_stdout
from verify_local_l2 import check_summary


def sample():
    lines = ["private runner output"]
    for number in (1, 2):
        for item in (1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 100):
            suffix = {
                2: "PARTIAL resolved=1/2 gaps=CERTIFICATES=1",
                3: "FAILED resolved=NA gaps=PROPERTY_AREAS_UNAVAILABLE",
                100: "FAILED resolved=0/3 gaps=SIGNATURE_UNCONFIGURED=1,DEX_UNCONFIGURED=1,TRACE=1",
            }.get(item, "OK resolved=2/2 gaps=NONE")
            lines.append(f"L2 item={item} round={number} readUs=120 status={suffix}")
        lines.append(f"L2 round={number} complete=9 partial=1 missing=2 payloads=11 bytes=1200 localUs=2500")
    return "\n".join(lines + ["OK (1 test)"])


class SummaryTest(unittest.TestCase):
    def test_absent_and_unresolved_are_distinct(self):
        printed = io.StringIO()
        with redirect_stdout(printed):
            check_summary("L2 item=unrelated private\n" + sample())
        self.assertEqual(26, len(printed.getvalue().splitlines()))
        self.assertNotIn("private", printed.getvalue())

    def test_reject_unbalanced_incomplete_or_replayed_results(self):
        for before, after in [
            ("item=1 ", "item=3 "), ("round=2", "round=1"), ("payloads=11", "payloads=10"),
            ("CERTIFICATES=1", "CERTIFICATES=2"), ("status=FAILED resolved=NA", "status=OK resolved=NA"),
            ("partial=1", "partial=0"), ("OK (1 test)", "failed"), ("gaps=NONE", "gaps=NONE extra"),
        ]:
            with self.subTest(before=before), self.assertRaises(RuntimeError), redirect_stdout(io.StringIO()):
                check_summary(sample().replace(before, after))


if __name__ == "__main__":
    unittest.main()
