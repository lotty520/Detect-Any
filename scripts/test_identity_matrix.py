import unittest

from identity_matrix import Trial, build_status, summarize


class MatrixTest(unittest.TestCase):
    def test_old_runtime_page_does_not_count_for_updated_target(self):
        old = "RI4LAB004 · Facts 1.0 · Rules 1"
        new = "RI4LAB005 · Facts 1.0 · Rules 1"
        self.assertEqual("STALE_BUILD", build_status(True, new, [old]))
        self.assertEqual("UNVERIFIED_ENTRY", build_status(False, new, [new]))
        self.assertEqual("UNVERIFIED_BUILD", build_status(True, new, []))
        self.assertEqual("UNVERIFIED_BUILD", build_status(True, new, [old, new]))
        cases = [Trial(build_status(True, new, [marker]) == "CURRENT") for marker in (old, new)]
        self.assertEqual(1, summarize(cases)["confirmed"])
        self.assertEqual(1, summarize(cases)["invalid"])

    def test_unconfirmed_and_empty(self):
        m = summarize([Trial(False)])
        self.assertEqual((1, 1, 0), (m["attempts"], m["invalid"], m["confirmed"]))
        self.assertIsNone(m["loader"]["recognized"])
        self.assertIsNone(m["union"]["difference"])

    def test_timeouts_unknown_and_same_source(self):
        both = frozenset(("process", "component"))
        loader = frozenset(("loader",))
        m = summarize([Trial(True, both, both, both, both, True), Trial(True, legacy=True),
                       Trial(True, both, both, both, both, False), Trial(True, loader, loader, legacy=False),
                       Trial(True), Trial(False)])
        self.assertEqual([1, 1, 1, 2], m["union"]["four"])
        self.assertEqual((2, 5), m["union"]["difference"])
        self.assertEqual((0, 1), m["loader"]["recognized"])
        self.assertEqual((1, 5), m["loader"]["full"])
        self.assertEqual(1, m["missing_legacy"])
        for key in ("loader", "component", "native", "process", "union"):
            self.assertEqual(5, sum(m[key]["four"]))

    def test_partial_cannot_be_difference(self):
        with self.assertRaises(ValueError):
            summarize([Trial(True, difference=frozenset(("loader",)))])


if __name__ == "__main__":
    unittest.main()
