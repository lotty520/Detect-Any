import io
import unittest
import zipfile
from c5_artifacts import public, manifest


def packed(entries):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    return data.getvalue()


class ArtifactTest(unittest.TestCase):
    def test_aar_and_host(self):
        aar = {"AndroidManifest.xml": b"<manifest/>", "classes.jar": packed({"Sdk.class": b"sdk"})}
        apk = {"classes.dex": b"sdk"}
        for original in (aar, apk):
            with zipfile.ZipFile(io.BytesIO(packed(original))) as archive:
                public(archive, original is aar)
            changes = [{"assets/risk-apps.json": b"{}"}, {"res/raw/private": b"{}"}]
            if original is aar:
                changes.extend([{"AndroidManifest.xml": b"<manifest><queries><package/></queries></manifest>"},
                                {"AndroidManifest.xml": b"<manifest><uses-permission/></manifest>"},
                                {"classes.jar": packed({"LocalAppCoverageTest.class": b"stub"})},
                                {"classes.jar": packed({"Sdk.class": b"expectedAppEvidence"})},
                                {"classes.jar": packed({"private.json": b"{}"})}])
            else:
                changes.append({"classes2.dex": b"LocalAppCoverageTest"})
            for change in changes:
                with zipfile.ZipFile(io.BytesIO(packed({**original, **change}))) as archive:
                    self.assertRaises(ValueError, public, archive, original is aar)

    def test_compiled_manifest(self):
        allowed = "  E: manifest (line=2)\n    E: uses-permission (line=5)\n"
        manifest(allowed, True)
        self.assertRaises(ValueError, manifest, allowed + "    E: queries\n      E: package", True)
        self.assertRaises(ValueError, manifest, "", True)
