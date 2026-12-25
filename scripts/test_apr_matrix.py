"""Synthetic APR assertions and read-only historical APV regression."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import apr_matrix as apr
import tp_certify as tp
from test_tp_matrix import fixture

ROOT = Path(__file__).resolve().parent
SAMPLE = tp.load(ROOT / "fixtures/apr-review.json")["apr1"][0]


def row(n=1, **overrides):
    return dict(SAMPLE, session=n, scan=n, **overrides)


def group(*records):
    result, = apr.paired(records)
    return result


def diagnostic(index, version):
    sample = fixture(index)
    fact = dict(version=version, proof="E-001", available=None, enabled=True)
    sample.update(schema=2, cases={"apatch.runtime": fact, "apatch.install": dict(fact, enabled=None)},
                  apatchDiagnostic=dict(processAbi="arm64-v8a", context="ordinary", channelProof=None,
                                        outcome="NO_MATCH", reason="NATIVE_ERROR", errno=2))
    return sample


class ReviewTest(unittest.TestCase):
    def test_distinguishes_new_observation_from_increment(self):
        result = group(row(1, old="hit"), row(2, old="hit", candidate="miss"), row(3),
                       row(4, candidate="unknown", new="unknown"))
        self.assertEqual(result["rates"], dict(baseline=[2, 4], combined=[3, 4], observation=[2, 4],
                                                overlap=[2, 4], gain=[1, 4], loss=[0, 4]))
        self.assertEqual(result["net_pp"], 25)
        self.assertEqual(result["counts"]["unreadable"], 1)
        self.assertEqual(result["counts"]["observation_overlap"], 1)

    def test_losses_and_unknown_do_not_cancel_each_other(self):
        result = group(row(1, old="hit", new="miss", candidate="miss"), row(2, old="hit"),
                       row(3), row(4, new="miss", candidate="miss"))
        self.assertEqual(result["net_pp"], 0)
        for k in ("overlap", "gain", "loss"):
            self.assertEqual(result["rates"][k], [1, 4])
        result = group(row(1, old="unknown"), row(2, old="hit", new="unknown", candidate="unknown"),
                       row(3, report="invalid"))
        self.assertEqual(result["valid"], [2, 3])
        self.assertEqual(result["counts"]["uncertain_change"], 2)
        self.assertEqual(result["rates"]["gain"], [0, 2])
        self.assertEqual(result["rates"]["loss"], [0, 2])

    def test_duplicate_conflict_retry_and_missing_pair(self):
        rows = [row(), row(2, report="invalid"), row(3, pair="missing"), row(4, pair="mismatch")]
        retry = dict(row(2, attempt="retry"), scan=5)
        summary = group(*rows, retry)
        self.assertEqual(summary, group(retry, *reversed(rows), *rows))
        self.assertEqual(summary["valid"], [3, 4])
        self.assertEqual(summary["rates"]["baseline"], [0, 1])
        self.assertEqual(summary["devices"], 1)
        for conflict in (row(old="hit"), dict(row(), session=3), dict(row(), scan=4)):
            with self.assertRaises(tp.InputError):
                group(row(), conflict)
        self.assertIsNone(group(row(pair="missing"))["net_pp"])

    def test_loading_mode_and_authorization_strata(self):
        for mode, truth in zip(("lkm", "boot", "both", "unknown"), ("yes", "na", "yes", "unknown")):
            r = row(load=mode)
            self.assertEqual(apr.truth(r), truth)
            self.assertEqual(apr.truth(dict(r, layer="root", root="yes")), "yes")
            self.assertEqual(apr.truth(dict(r, layer="host", host="apatch")), "yes")
            self.assertEqual(group(r, r)["counts"]["main"], 1)
        rows = [row(), row(2, launch="instrumented"), row(3, grant="yes"), row(4, tier="L3"),
                row(5, runtime="2"), row(6, excluded="yes"), row(7, identity="other")]
        self.assertEqual(len(apr.paired(rows)), len(rows))

    def test_backend_role_and_independent_host(self):
        for backend, kind, expected in [
            ("overlay", "overlay", "yes"), ("magic", "bind", "yes"), ("magic", "overlay", "unknown"),
            ("vfs", "none", "na"), ("mixed", "bind", "yes"), ("unknown", "overlay", "unknown")
        ]:
            self.assertEqual(apr.truth(row(layer="mount", backend=backend, object=kind)), expected)
        mixed = row(layer="mount", backend="mixed", object="overlay", type_check="match")
        other = dict(mixed, source=2, object="bind")
        results = apr.paired([mixed, mixed, other])
        self.assertEqual([r["counts"]["positive"] for r in results], [1, 1])
        for host, expected in [("ksu_only", "no"), ("apatch", "yes"), ("both", "unknown"),
                               ("unknown", "unknown"), ("absent", "no")]:
            for provider in ("different", "verified", "unknown"):
                r = row(layer="host", module="yes", host=host, provider=provider)
                self.assertEqual(apr.truth(r), expected)
        self.assertEqual(group(row(layer="host", host="ksu_only"))["errors"], [1, 1])
        self.assertIsNone(group(row(layer="host", host="both"))["errors"])
        self.assertEqual(group(row(layer="root", root="no"))["negative_metric"], "upgrade")
        self.assertEqual(group(row(layer="layout", target="no", new="unknown"))["counts"]["negative_unknown"], 1)

    def test_misattribution_vetoes_same_candidate_across_host_groups(self):
        # Unit fixtures exercise the device branch without writing certification records.
        pos = row(origin="device", layer="host", host="apatch", module="yes",
                  backend="overlay", object="overlay", load="boot", type_check="match")
        neg = dict(pos, device=2, family=2, host="ksu_only", role="near", runtime="unknown")
        options = dict(direct=True, controls=True, certified=True, clean_vendors=2)

        def evaluate(**changes):
            batch = [pos, dict(neg, **changes)]
            reports = apr.paired(batch)
            self.assertEqual(reports, apr.paired(batch[::-1] + batch))
            hit, = [r for r in reports if r["group"]["host"] == "apatch"]
            self.assertEqual(hit["rates"]["combined"], [1, 1])
            self.assertIsNone(hit["errors"])
            return apr.review(hit, **options)

        for changes in ({}, {"candidate": "miss"}, {"new": "miss"}):
            result = evaluate(**changes)
            self.assertEqual((result["observation"], result["increment"]), ("reject", "reject"))
            self.assertIn("scope_counterexample", result["reasons"])
        for changes in ({"host": "both"}, {"host": "unknown"}, {"origin": "synthetic"},
                        {"report": "invalid"}, {"attempt": "retry"}, {"pair": "missing"},
                        {"new": "miss", "candidate": "miss"}, {"new": "unknown", "candidate": "unknown"},
                        {"revision": 2}, {"build": 2}, {"test_build": 2}, {"tier": "L3"},
                        {"layer": "root"}, {"abi": "armeabi-v7a"}, {"backend": "magic"},
                        {"load": "lkm"}, {"source": 2}):
            self.assertNotIn("scope_counterexample", evaluate(**changes)["reasons"])

    def test_hide_negative_veto_is_limited_to_its_own_target(self):
        pos = row(origin="device", layer="hide", root="yes", source=5, reference="paired",
                  independent="changed", visible="no")
        neg = dict(pos, device=2, independent="unchanged", visible="yes")
        entries = apr.paired([pos, neg, dict(pos, source=6)])
        options = dict(direct=True, controls=True, certified=True, clean_vendors=2, hidden_pair=True)
        verdicts = {(g["group"]["target_id"], g["group"]["effect"]): apr.decision(g, **options)
                    for g in entries}
        self.assertEqual(verdicts[(5, "yes")], ("reject", "reject"))
        self.assertEqual(verdicts[(5, "no")], ("reject", "reject"))
        self.assertEqual(verdicts[(6, "yes")], ("pass", "pass"))

    def test_independent_reference_only(self):
        positive = row(layer="hide", root="yes", reference="paired", independent="changed", visible="no")
        negative = dict(positive, independent="unchanged", visible="yes", new="miss")
        self.assertEqual(apr.truth(positive), "yes")
        self.assertEqual(apr.truth(negative), "no")
        self.assertEqual(group(negative)["errors"], [0, 1])
        self.assertEqual(group(positive)["rates"]["combined"], [1, 1])
        self.assertEqual(apr.truth(dict(positive, visible="yes")), "unknown")
        self.assertEqual(apr.truth(dict(positive, root="no")), "na")
        self.assertEqual(apr.truth(dict(positive, reference="outside")), "na")
        for ref in ("expired", "conflict", "permission", "namespace", "changed_target", "wrong_window",
                    "invisible", "switch", "shell", "failed", "unlocked", "software", "unknown"):
            r = dict(positive, reference=ref, grant="yes", excluded="yes")
            self.assertEqual(apr.truth(r), "unknown")
            self.assertIsNone(group(r)["rates"]["combined"])
            self.assertIsNone(group(r)["errors"])
            self.assertEqual(apr.truth(dict(r, layer="root")), "yes")

    def test_hide_targets_are_independent_even_with_the_same_effect(self):
        first = row(layer="hide", root="yes", reference="paired", source=5,
                    independent="changed", visible="no")
        second = dict(first, source=6, candidate="miss", new="miss")
        retry = dict(second, scan=2, attempt="retry", new="hit")
        records = [first, second, retry]
        results = apr.paired(records)
        self.assertEqual(results, apr.paired(list(reversed(records)) + records))
        self.assertEqual([r["group"]["target_id"] for r in results], [5, 6])
        self.assertEqual([r["rates"]["combined"] for r in results], [[1, 1], [0, 1]])
        self.assertEqual(results[1]["counts"]["repeat_changed"], 1)
        with self.assertRaises(tp.InputError):
            apr.paired([first, dict(second, source=5)])
        later = dict(second, session=2, scan=3)
        self.assertEqual(len(apr.paired([first, later])), 2)

    def test_paired_hide_needs_independent_target_presence(self):
        hit = row(layer="hide", root="yes", reference="paired", independent="changed", visible="no")
        miss = dict(hit, independent="unchanged", visible="yes", new="miss")
        for case in (hit, miss):
            for target in ("unknown", "no", "na"):
                sample = dict(case, target=target)
                result = group(sample)
                self.assertEqual(result["group"]["effect"], "unknown")
                self.assertEqual(result["counts"]["hide_target_" + target], 1)
                self.assertIsNone(result["rates"]["combined"])
                self.assertIsNone(result["errors"])
                self.assertEqual(apr.truth(dict(sample, layer="root")), "yes")
        for ref in ("permission", "wrong_window", "namespace", "switch"):
            self.assertEqual(group(dict(hit, reference=ref))["counts"]["hide_reference_" + ref], 1)
        self.assertEqual(group(dict(hit, visible="yes"))["counts"]["hide_inconsistent"], 1)
        self.assertEqual(group(dict(hit, root="unknown"))["counts"]["hide_root_unknown"], 1)
        self.assertEqual(group(dict(hit, root="no"))["counts"]["na"], 1)
        self.assertEqual(group(dict(hit, reference="outside", target="na"))["counts"]["na"], 1)

    def test_original_strict_and_ordinary_are_independent(self):
        samples = [diagnostic(i, "11307") for i in (1, 2)]
        result, = apr.runtime(samples * 2)["groups"]
        self.assertIsNone(result["strict"])
        self.assertEqual(result["counts"]["Pending"], 2)
        self.assertEqual(result["ordinary_l2"], [0, 2])
        self.assertEqual(result["counts"]["NATIVE_ERROR"], 2)

    def test_pass_pending_rejection_and_scope(self):
        options = dict(current=True, direct=True, controls=True, clean_vendors=2,
                       certified=True, counterexample=False, shared_failure=False)
        def verdict(sample=None, **args):
            return apr.decision(group(sample or row(origin="device")), **dict(options, **args))
        self.assertEqual(verdict(), ("pass", "pass"))
        self.assertEqual(verdict(row()), ("pending", "pending"))
        self.assertEqual(verdict(row(origin="device", candidate="miss", new="miss"), direct=False),
                         ("pending", "reject"))
        self.assertEqual(verdict(row(origin="device", layer="hide", root="yes", reference="paired",
                                     independent="changed", visible="no")), ("pending", "pending"))
        self.assertEqual(verdict(row(origin="device", old="hit")), ("pass", "reject"))
        for key in ("current", "direct", "controls", "certified", "clean_vendors"):
            self.assertEqual(verdict(**{key: False}), ("pending", "pending"))
        for key in ("shared_failure", "counterexample"):
            self.assertEqual(verdict(controls=False, **{key: True}), ("reject", "reject"))
        for key, value in [("launch", "instrumented"), ("grant", "unknown"), ("grant", "yes")]:
            self.assertEqual(verdict(row(origin="device", **{key: value})), ("pass", "pending"))
        self.assertEqual(verdict(row(origin="device", old="unknown")), ("pending", "pending"))

    def test_gain_cannot_borrow_a_candidate_from_another_scan(self):
        options = dict(current=True, direct=True, controls=True, clean_vendors=2,
                       certified=True, counterexample=False, shared_failure=False)
        first = row(origin="device", old="hit")
        second = row(2, origin="device", candidate="miss")
        report = group(first, second)
        self.assertEqual(report["rates"]["gain"], [1, 2])
        self.assertEqual(apr.decision(report, **options), ("pass", "pending"))
        self.assertEqual(apr.decision(group(first, dict(second, candidate="hit")), **options),
                         ("pass", "pass"))

    def test_missing_controls_and_false_observations_block_admission(self):
        options = dict(current=True, direct=True, controls=True, clean_vendors=2,
                       certified=True, counterexample=False, shared_failure=False)
        positive = row(origin="device", layer="layout")
        negative = row(2, origin="device", layer="layout", target="no", new="unknown", candidate="unknown")
        pending = group(positive, negative)
        self.assertEqual(apr.decision(pending, **options), ("pending", "pending"))
        suppressed = group(positive, dict(negative, new="miss", candidate="hit"))
        self.assertEqual(suppressed["errors"], [0, 1])
        self.assertEqual(suppressed["candidate_errors"], [1, 1])
        self.assertEqual(apr.decision(suppressed, **dict(options, controls=False)), ("reject", "reject"))
        for check in ("unknown", "mismatch"):
            overlay = group(row(origin="device", layer="mount", backend="overlay",
                                object="overlay", type_check=check))
            self.assertEqual(apr.decision(overlay, **options), ("pending", "pending"))

    def test_boot_group_and_masked_alternate_stay_out_of_candidate_rates(self):
        control = group(row(load="boot", target="unknown", candidate="miss", new="miss"))
        self.assertEqual(control["counts"]["na"], 1)
        self.assertIsNone(control["rates"]["observation"])
        primary = group(row(layer="layout", load="boot", old="hit", candidate="unknown"))
        self.assertEqual(primary["rates"]["overlap"], [1, 1])
        self.assertEqual(primary["counts"]["unreadable"], 1)
        self.assertEqual(primary["counts"]["candidate_decidable"], 0)
        self.assertIsNone(primary["candidate_hit_rate"])
        self.assertIn("unreadable", apr.review(primary)["reasons"])

    def test_cli_reports_gaps_without_using_synthetic_data_as_approval(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(apr.main([str(ROOT / "fixtures/apr-review.json")]), 0)
        entry, = json.loads(buf.getvalue())["paired"]
        self.assertEqual(entry["candidate_hit_rate"], [1, 1])
        self.assertEqual(entry["preliminary"]["increment"], "pending")
        self.assertIn("no_ordinary_device", entry["preliminary"]["reasons"])
        self.assertIn("clean_vendors", entry["preliminary"]["reasons"])
        self.assertIn("dual_certification", entry["preliminary"]["reasons"])

    def test_repeated_views_do_not_create_independent_truth(self):
        records = []
        for device in (1, 2, 3):
            clean = device == 3
            for session, tier in enumerate(("L2", "L3"), start=1):
                for attempt in range(3):
                    for layer in ("layout", "component", "mount"):
                        sample = row(session, device=device, family=device, tier=tier, layer=layer,
                                     role="clean" if clean else "unknown", root="no" if clean else "unknown",
                                     excluded="unknown" if clean else "no",
                                     target="no" if clean else "unknown", load="unknown", new="miss",
                                     candidate="miss", attempt="retry" if attempt else "main")
                        records.append(dict(sample, scan=session * 10 + attempt))
        result = apr.paired(records)
        self.assertEqual(result, apr.paired(list(reversed(records)) + records))
        self.assertEqual(len(result), 3 * 2 * 3)
        for entry in result:
            scope = entry["group"]
            self.assertEqual(entry["valid"], [1, 1])
            self.assertEqual(entry["counts"]["repeat_same"], 2)
            self.assertIsNone(entry["net_pp"])
            if scope["role"] == "clean" and scope["layer"] in ("layout", "component"):
                self.assertEqual(entry["errors"], [0, 1])
                self.assertEqual(scope["effect"], "na")
            else:
                self.assertIsNone(entry["errors"])
            if scope["role"] != "clean":
                self.assertEqual((scope["grant"], scope["excluded"]), ("no", "no"))
                self.assertEqual(scope["effect"], "unknown")
                self.assertEqual(scope["load"], "unknown")
        history = [diagnostic(1, "11142"), diagnostic(2, "11307")]
        groups = apr.runtime(history)["groups"]
        self.assertEqual({g["group"][1] for g in groups}, {"11142", "11307"})
        for g in groups:
            self.assertEqual(g["ordinary_l2"], [0, 1])
            self.assertIsNone(g["strict"])
            self.assertEqual(g["counts"]["Pending"], 1)

    def test_cross_layer_conflicts_and_changed_repeats(self):
        with self.assertRaises(tp.InputError):
            apr.paired([row(), row(layer="layout", runtime="2")])
        changed = dict(row(2, attempt="retry", new="miss"), session=1)
        result = group(row(), changed)
        self.assertEqual(result["counts"]["repeat_changed"], 1)
        self.assertEqual(result["rates"]["combined"], [1, 1])
        self.assertEqual(group(changed)["counts"]["repeat_unpaired"], 1)
        self.assertEqual(group(row(), dict(changed, new="unknown"))["counts"]["repeat_unknown"], 1)

    def test_no_raw_fields_or_error_echo(self):
        marker = "PRIVATE_MARKER"
        for invalid in [row(path=marker), row(runtime=marker), row(device=marker), row(layer=marker)]:
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / marker
                path.write_text(json.dumps({"apr1": [invalid]}))
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf), contextlib.redirect_stdout(buf):
                    self.assertEqual(apr.main([str(path)]), 3)
                self.assertNotIn(marker, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
