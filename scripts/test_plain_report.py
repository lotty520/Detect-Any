from dataclasses import replace
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from plain_batch import MATRIX
from plain_device import Terminal
from plain_preflight import DEVICES
from plain_report import Matrix, main, observe, review
from plain_shark import Consumption, parse_evidence

COUNTS = (32,1,12,2,4,6,7,5,3,1,3,1)
STATES = tuple(map(int, "111100100111"))
PROJECTION = bytes(32)
EVIDENCE = ((205,100,"A","110011"),)


def ok(local=1000000000, total=1700000000):
    return Terminal("ok",(1,local-3,1,1,total-local,total),COUNTS,PROJECTION)


def consumed(positive):
    return Consumption(1 if positive else 2,True,1300,COUNTS,STATES,(1000,)*8,PROJECTION,
                       EVIDENCE if positive else ())


def matrix():
    result = Matrix("synthetic","0"*64,{d:list(COUNTS) for d in DEVICES})
    result.data["clean"] = True
    result.data["controls"] = dict.fromkeys(DEVICES, True)
    result.data["reviews"]["pixel"]["205/100/A/110011"] = "expected"
    return result


def complete(change=None):
    result = matrix()
    for i, slot in enumerate(MATRIX):
        pair = ok(), consumed(slot.device == "pixel")
        if change:
            pair = change(i, pair)
        result.accept(slot, pair)
    return result.data


class ReportTest(unittest.TestCase):
    def test_device_requires_complete_independent_ledger(self):
        data = complete()
        data.update(source="device", apk="a"*64)
        self.assertFalse(review(data)["passed"])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"accounting"
            lines = ["started 0 0"]
            for i in range(440):
                lines.extend((f"reserved {i+1} {i}", f"finished {i+1} {i+1}"))
            lines.append("complete 440 440")
            path.write_text("\n".join(lines))
            result = review(data, path)
            self.assertTrue(result["executionComplete"] and result["passed"])
            self.assertEqual(result["accounting"]["byDevice"], dict.fromkeys(DEVICES,220))
            self.assertRaises(ValueError,review,complete(),path)
            for broken in (lines[:-1],lines[:4]+lines[5:],lines[:4]+lines[3:],
                           lines[:-3]+["complete 439 439"]):
                path.write_text("\n".join(broken))
                self.assertRaises(ValueError,review,data,path)
            path.write_text("\n".join(lines[:-1]+["aborted 440 440"]))
            self.assertFalse(review(data,path)["passed"])

    def test_interrupted_ledger_keeps_attempt_upper_bound(self):
        trial = matrix()
        trial.data.update(source="device", apk="a"*64)
        trial.accept(MATRIX[0], (ok(), consumed(True)))
        trial.uncertain(MATRIX[1])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"accounting"
            path.write_text("started 0 0\nreserved 1 0\nfinished 1 1\nreserved 2 1\naborted 2 1\n")
            result = review(trial.data, path)
            self.assertFalse(result["executionComplete"])
            self.assertEqual(2,result["accounting"]["reserved"])
            self.assertEqual(1,result["groups"]["pixel/idle/warm"]["upperBound"])

    def test_four_boundaries(self):
        for offset in (-1,0,1):
            for slot, limit, violates in ((MATRIX[0],2500000000,offset>=0),
                                           (MATRIX[1],1500000000,offset>0)):
                observed = observe(slot,ok(limit+offset,3000000000),consumed(True))
                self.assertEqual(int(violates), observed["overLocal"])
            cold = observe(MATRIX[0],ok(2499999999,7500000000+offset),consumed(True))
            self.assertEqual(int(offset>=0), cold["deadline"])
            values = complete(lambda i, pair: (ok(1500000000,2000000000+offset),pair[1])
                              if i % 11 else pair)
            self.assertEqual(offset<=0, review(values)["passed"])

    def test_nearest_rank_and_cold_raw_values(self):
        data = complete()
        group = data["groups"]["pixel/idle/warm"]
        for i in range(5):
            group["clientUs"][i][-2:] = [1100000,2100000]
        report = review(data)
        self.assertTrue(report["passed"])
        self.assertEqual(10,len(report["groups"]["pixel/idle/cold"]["coldTotalUs"]))
        group["clientUs"][5][-2:] = [1100000,2100000]
        self.assertFalse(review(data)["passed"])

    def test_timeout_consumed_or_missing(self):
        for callback in (consumed(True), None, "consumed-unverified"):
            data = complete(lambda i,p: (Terminal("timeout"),callback) if i==0 else p)
            report = review(data)
            self.assertFalse(report["passed"])
            g = report["groups"]["pixel/idle/cold"]
            self.assertEqual("1/10",g["failureRate"])
            self.assertEqual("9/10" if callback is None else "10/10",g["callbackRate"])
            self.assertEqual(1,g["timeouts"])

    def test_invalid_coverage_or_projection(self):
        for value in (replace(consumed(True),projection=b"wrong"),
                      replace(consumed(True),verified=False),
                      replace(consumed(True),resolved=COUNTS[:-1]+(0,),statuses=STATES[:-1]+(3,)),
                      replace(consumed(True),kind=0,evidence=())):
            self.assertFalse(review(complete(lambda i,p: (ok(),value) if not i else p))["passed"])
        lower = (31,) + COUNTS[1:]
        data = complete(lambda i,p: (replace(ok(),resolved=lower),replace(consumed(True),resolved=lower))
                        if not i else p)
        self.assertFalse(review(data)["passed"])

    def test_gap_duplicate_and_bad_counts(self):
        data = complete()
        del data["groups"]["redmi/busy/cold"]
        result = review(data)
        self.assertFalse(result["passed"])
        self.assertIsNone(result["groups"]["redmi/busy/cold"]["failureRate"])
        trial = matrix()
        trial.accept(MATRIX[0],(ok(),consumed(True)))
        self.assertRaises(ValueError,trial.accept,MATRIX[0],(ok(),consumed(True)))
        trial.uncertain(MATRIX[1])
        lost = review(trial.data)["groups"]["pixel/idle/warm"]
        self.assertIsNone(lost["attempts"])
        self.assertIsNone(lost["failureRate"])
        self.assertEqual(1,lost["upperBound"])
        for field in ("callbacks","attempts","coded","attributed"):
            bad = complete()
            bad["groups"]["pixel/idle/cold"][field] = None
            self.assertRaises(ValueError,review,bad)

    def test_reject_invalid_evidence_and_frame(self):
        for raw in (b"405,11,B110010 PRIVATE_MARKER",b"405,11,X110010"):
            self.assertRaises(ValueError,parse_evidence,raw)
        for callback in (replace(consumed(True),size=16385),replace(consumed(True),size=0),
                         replace(consumed(True),statuses=STATES[:-1]),
                         replace(consumed(True),evidence=((205,5,"A","110011"),))):
            self.assertRaises(ValueError,observe,MATRIX[0],ok(),callback)
        self.assertRaises(ValueError,observe,MATRIX[0],replace(ok(),times=(1,)*6),consumed(True))

    def test_across_codes_and_no_405_exemption(self):
        row = (405,11,"B","110010")
        callback = replace(consumed(False),kind=3,evidence=(row,row,(405,6,"C","101000")))
        data = complete(lambda i,p: (ok(),callback) if i==220 else p)
        self.assertEqual({"405":1},data["groups"]["redmi/idle/cold"]["codes"])
        for verdict in ("unknown","false-positive","expected"):
            data["reviews"]["redmi"] = {"405/11/B/110010":verdict, "405/6/C/101000":verdict}
            self.assertEqual(verdict=="expected",review(data)["passed"])

    def test_offline_exit_and_no_sensitive_echo(self):
        data = complete()
        with tempfile.TemporaryDirectory() as temp, patch("subprocess.Popen") as calls:
            path = Path(temp)/"counters.json"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                path.write_text(json.dumps(data))
                self.assertEqual(0, main(path))
                data["clean"] = False
                path.write_text(json.dumps(data))
                self.assertEqual(1, main(path))
                for payload in ('{"a":1,"a":2}',json.dumps(dict(data,secret="PRIVATE_MARKER"))):
                    path.write_text(payload)
                    self.assertEqual(2,main(path))
            calls.assert_not_called()
            self.assertNotIn("PRIVATE_MARKER",output.getvalue())
