"""Synthetic contamination cases. No private data or signing keys required."""
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from check_online_candidate import MODULES, ROOT, VERSION, check_upload, verify
from record_online_candidate import verify_signer
import zipfile

from check_public_artifacts import scan, check_library, manifest


def archive(entries):
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buffer.getvalue()


class IsolationTest(unittest.TestCase):
    def test_negotiated_upload(self):
        name = "detectany-upload.fp"
        index = (ROOT / "online-sdk/src/main/resources" / name).read_bytes()
        markers = b"X-Shark-Upload application/vnd.detectany.upload-v1"
        with zipfile.ZipFile(BytesIO(archive({name: index}))) as sdk:
            check_upload(sdk, markers)
            with self.assertRaisesRegex(ValueError, "upload path"):
                check_upload(sdk, b"X-Shark-Upload")
        for files in ({}, {name: index[:-1] + bytes([index[-1] ^ 1])}):
            with zipfile.ZipFile(BytesIO(archive(files))) as sdk, self.assertRaises(ValueError):
                check_upload(sdk, markers)
        with self.assertRaisesRegex(ValueError, "marker"):
            scan("embedded.jar", archive({"catalog.derbin": b"server-only"}))

    def test_native_build_metadata(self):
        name = "lib/arm64-v8a/libdetectany_native.so"
        for marker in (b".debug_info", b".zdebug_line", b"/Users/build/", b"/home/runner/",
                       b"C:\\Users\\build\\", b"/workspace/core/native-platform/src/"):
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, "build metadata"):
                scan("embedded.jar", archive({name: b"\x7fELF\x00" + marker + b"\x00"}))
        scan(name, b"\x7fELF\x00.note.gnu.build-id\x00")

    def test_renamed_nested_policy(self):
        for entry in ("classes.jar", "libs/other.bin"):
            files = {"AndroidManifest.xml": b"<manifest/>", "classes.jar": archive({})}
            files[entry] = archive({"a/b.class": b"\xca\xfe\xba\xbe\x00matchRuleIdPrefixes"})
            with self.assertRaisesRegex(ValueError, "marker"):
                scan("sdk.aar", archive(files))

    def test_policy_markers(self):
        for path, data in {
            "generated/a.java": b"byte[] deviceBaselines",
            "classes2.dex": b"dex\n039\x00Lcom/detectany/core/engine/A;",
            "resources.arsc": "dexStrings".encode("utf-16le"),
            "res/raw/photo": b'{"weight" : 40}',
            "assets/replay.bin": b"unknown",
            "old/QuickTable.class": b"fixture",
            "renamed/reader": b"https://example.invalid/v2/tickets",
            "nested/input": b'{"valueContains":"fixture"}',
            "assets/observation-inputs.json": b"{}",
            "jni/arm64-v8a/liba.so": b"\x7fELFDPK\x01\x00\x00\x00\x02\x00\x01",
            "lib/armeabi-v7a/liba.so": b"\x7fELF\x00certPins",
            "lib/arm64-v8a/libshark_packages.so": b"unknown",
        }.items():
            with self.subTest(path=path), self.assertRaises(ValueError):
                scan(path, data)

    def test_manifest(self):
        for entry in ("queries", "uses-permission", "uses-permission-sdk-23"):
            with self.assertRaisesRegex(ValueError, "permissions"):
                check_library(f"<manifest><{entry}/></manifest>".encode())

    def test_demo_visibility_is_not_inherited_by_hosts(self):
        def inspect(role, permissions):
            text = "".join(f"uses-permission: name='{p}'\n" for p in permissions)
            with patch("check_public_artifacts.android_tool", return_value="tool"), \
                    patch("subprocess.check_output", side_effect=["", text]):
                manifest(Path("app-release-unsigned.apk"), role)
        host = ["android.permission.INTERNET"]
        app = host + ["android.permission.ACCESS_NETWORK_STATE", "android.permission.DETECT_SCREEN_RECORDING",
                      "com.detectany.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"]
        query = ["android.permission.QUERY_ALL_PACKAGES"]
        inspect("app", app + query)
        inspect("host", host)
        for role, items in [("host", host + query), ("app", app), ("app", app + query * 2),
                            ("app", app + query + ["android.permission.READ_CONTACTS"])]:
            with self.assertRaisesRegex(ValueError, "permission mismatch"):
                inspect(role, items)

    def test_missing_abi(self):
        files = {"AndroidManifest.xml": b"<manifest/>", "classes.jar": archive({}),
                 "jni/arm64-v8a/libdetectany_native.so": b"\x7fELF" + bytes(14) + b"\xb7\x00"}
        with self.assertRaisesRegex(ValueError, "Missing armeabi-v7a"):
            scan("native-platform-test.aar", archive(files))

    def test_wrong_signer(self):
        with patch("record_online_candidate.android_tool", return_value="tool"), \
                patch("subprocess.check_output", return_value="Signer #1 certificate SHA-256 digest: " + "a"*64):
            with self.assertRaisesRegex(ValueError, "certificate"):
                verify_signer(Path("example.apk"), "b"*64)

    def test_missing_artifact_and_old_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, ext in MODULES.items():
                path = root / "com/detectany" / name / VERSION / f"{name}-{VERSION}.{ext}"
                path.parent.mkdir(parents=True)
                path.touch()
                path.with_suffix(".pom").write_text(
                    f"<project><groupId>com.detectany</groupId><artifactId>{name}</artifactId>"
                    f"<version>{VERSION}</version></project>")
            sdk = root / "com/detectany/online-sdk" / VERSION / f"online-sdk-{VERSION}.pom"
            with self.assertRaisesRegex(ValueError, "dependency graph"):
                verify(root)
            sdk.write_text(sdk.read_text().replace("</project>", "<dependencies><dependency>"
                           "<groupId>com.detectany</groupId><artifactId>native-platform</artifactId>"
                           "<version>old</version></dependency></dependencies></project>"))
            with self.assertRaisesRegex(ValueError, "wrong runtime"):
                verify(root)
            sdk.unlink()
            with self.assertRaisesRegex(ValueError, "four expected"):
                verify(root)

    def test_authorized_summary(self):
        scan("classes.dex", b"OnlineSdk$RiskCategory\x00score\x00conclusive\x00confidence\x00ProbeCap")
        scan("a.class", b"\xca\xfe\xba\xbe\x03DPK\x01")
        scan("sdk.aar", archive({"AndroidManifest.xml": b"<manifest/>",
                                 "classes.jar": archive({"X.class": b"RiskCategory"})}))


if __name__ == "__main__":
    unittest.main()
