from contextlib import contextmanager, nullcontext
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import plain_acceptance
from plain_batch import DEVICES, MATRIX, schedule
from plain_report import review
from test_plain_batch import trial
from test_plain_report import COUNTS, ok, consumed


class AcceptanceTest(unittest.TestCase):
    def test_no_device_without_exact_approval(self):
        scope = trial()
        with patch("plain_acceptance.Phone") as phone:
            for wrong in (None,replace(scope,port=10443),replace(scope,apk="e"*64)):
                with self.assertRaises(ValueError):
                    plain_acceptance.execute(scope,wrong,lambda:False,{}, {}, {},None,None,None,None)
            phone.assert_not_called()

    def test_profile_switch_and_cleanup(self):
        for broken in (False,True):
            with self.subTest(broken=broken), tempfile.TemporaryDirectory() as folder:
                self.exercise(Path(folder),broken)

    def test_failed_installation_stops_before_any_collection(self):
        for device in DEVICES:
            with self.subTest(device=device), tempfile.TemporaryDirectory() as folder:
                self.exercise(Path(folder),False,denied=device)

    def exercise(self,root,broken,denied=None):
        scope = trial()
        active = []
        cleared = []
        installed = []
        channel = Mock()
        channel.getsockname.return_value = ("127.0.0.1",scope.control)
        original = {d:("host","test",[]) for d in DEVICES}
        visited = []

        class FakePhone:
            def __init__(self, serial, device, approved):
                self.device = device

            def baseline(self):
                return original[self.device]

            def adb(self,*args):
                return "35"

            @contextmanager
            def installed_batch(self,baseline):
                if self.device == denied:
                    raise PermissionError()
                installed.append(self.device)
                try:
                    yield
                finally:
                    installed.remove(self.device)

            @contextmanager
            def connected(self):
                if installed != list(reversed(DEVICES)): raise AssertionError()
                if active: raise AssertionError()
                active.append(self.device)
                try:
                    yield
                finally:
                    cleared.append(active.pop())

            @contextmanager
            def launch(self,first,*args):
                self.identity = first
                yield self

            def matches(self,slot,current):
                return current == scope and self.device == slot.device

            def ready(self,slot):
                pass

            def attempt(self,slot,guard):
                if broken and slot == MATRIX[220]:
                    raise ConnectionError()
                guard()
                visited.append(slot)
                return ok(),consumed(slot.device=="pixel")

            def completed(self):
                pass

        def run(*args,**kwargs):
            schedule(*args,directory=root/"persistent",**kwargs)

        dest = root / "sample.json"
        with patch.object(plain_acceptance,"Phone",FakePhone), patch.object(plain_acceptance,"preflight"), \
             patch.object(plain_acceptance,"inspect_apk",return_value=scope.apk), \
             patch.object(plain_acceptance,"child",return_value=nullcontext()), \
             patch.object(plain_acceptance,"Listener",return_value=Mock(port=scope.port)), \
             patch.object(plain_acceptance,"schedule",side_effect=run):
            args = (scope,scope,lambda:False,dict(zip(DEVICES,("one","two"))),original,
                    dict.fromkeys(DEVICES,COUNTS),root,None,(channel,None),dest)
            if denied:
                self.assertRaises(PermissionError,plain_acceptance.execute,*args)
                self.assertEqual((installed,active,visited,cleared),([],[],[],[]))
                self.assertEqual((root/"persistent"/scope.batch.hex).read_text(),"started 0 0\naborted 0 0\n")
                self.assertTrue(json.loads(dest.read_bytes())["clean"])
                return
            if broken:
                self.assertRaises(ConnectionError,plain_acceptance.execute,*args)
            else:
                self.assertEqual(440,plain_acceptance.execute(*args))
            data = json.loads(dest.read_bytes())
            self.assertEqual(data["interrupted"],"redmi/idle/cold" if broken else None)
            self.assertEqual(len(visited),220 if broken else 440)
            self.assertFalse(review(data)["passed"])  # no independent device controls
            self.assertEqual(cleared,list(DEVICES))
            self.assertEqual(installed,[])
            self.assertTrue(data["clean"])
            dest.rename(root/"archived.json")
            self.assertRaises(FileExistsError,plain_acceptance.execute,*args)
            self.assertEqual(len(visited),220 if broken else 440)
