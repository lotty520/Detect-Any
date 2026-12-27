"""Run after building the two pilot archives."""
import io
import os
from pathlib import Path
import unittest
import zipfile

import pilot_distribution as dist


class DistributionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if "DA_TEST_REPOSITORIES" in os.environ:
            dist.DIST = Path(os.environ["DA_TEST_REPOSITORIES"])
        cls.repos = dist.repositories()

    def modified(self, change, update_hashes=True):
        files = self.repos["android-debug"].copy()
        original = dist.manifest(files)
        change(files)
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as out:
            for key, value in files.items():
                out.writestr(key, value)
            out.writestr("SHA256SUMS", dist.manifest(files) if update_hashes else original)
        return data

    def test_only_wire_shared(self):
        self.assertEqual(set.intersection(*map(set, self.repos.values())),
                         {dist.artifact("wire"), dist.artifact("wire", "pom")})

    def test_external_host_cannot_fall_back(self):
        with self.assertRaises(FileNotFoundError):
            dist.repositories({"android-debug": dist.archive_path("android-debug"),
                               "java17": dist.DIST / "missing-backend.zip"})

    def test_http_adapter_is_explicit_and_host_only(self):
        with self.assertRaisesRegex(ValueError, "requires"):
            dist.stage(http_service=Path("unused.jar"))
        with self.assertRaisesRegex(ValueError, "adapter contents"):
            dist.verify_http_service(io.BytesIO(self.repos["java17"][dist.artifact("session-host")]))

    def test_https_transport_is_explicit_and_separate(self):
        with self.assertRaisesRegex(ValueError, "requires"):
            dist.stage(https_transport=Path("unused.aar"))
        with self.assertRaisesRegex(ValueError, "transport classes"):
            dist.verify_transport(io.BytesIO(self.repos["android-debug"][dist.artifact("collector-sdk")]))

    def test_wire_drift_even_with_valid_hashes(self):
        def drift(files):
            key = dist.artifact("wire")
            data = io.BytesIO(files[key])
            with zipfile.ZipFile(data, "a") as jar:
                jar.writestr("com/detectany/protocol/Extra.class", b"drift")
            files[key] = data.getvalue()
        with self.assertRaisesRegex(ValueError, "Different wire"):
            dist.repositories({"android-debug": self.modified(drift), "java17": dist.archive_path("java17")})

    def test_missing_extra_or_wrong_side(self):
        for key in ("../local.properties", dist.artifact("session-host"), "signer.jks"):
            with self.assertRaisesRegex(ValueError, "contents"):
                dist.verify(self.modified(lambda files: files.update({key: b"x"})), "android-debug")
        with self.assertRaisesRegex(ValueError, "contents"):
            dist.verify(self.modified(lambda files: files.pop(dist.artifact("native-platform"))), "android-debug")

    def test_checksum_and_module_substitution(self):
        def replace(files):
            files[dist.artifact("wire")] = self.repos["java17"][dist.artifact("session-host")]
        with self.assertRaisesRegex(ValueError, "Checksum"):
            dist.verify(self.modified(replace, False), "android-debug")
        with self.assertRaisesRegex(ValueError, "classes"):
            dist.verify(self.modified(replace), "android-debug")

    def test_unexpected_resources_in_libraries(self):
        def insert(files):
            data = io.BytesIO(files[key])
            with zipfile.ZipFile(data, "a") as jar:
                jar.writestr("assets/guard-v1.bin", bytes(36))
            files[key] = data.getvalue()
        for module in ("collector-sdk", "wire"):
            key = dist.artifact(module)
            with self.subTest(module=module), self.assertRaisesRegex(ValueError, "Unexpected"):
                dist.verify(self.modified(insert), "android-debug")

    def test_injected_strategy_dependency(self):
        def change(files):
            key = dist.artifact("collector-sdk", "pom")
            files[key] = files[key].replace(b"collector-runtime", b"strategy-engine")
        with self.assertRaisesRegex(ValueError, "dependencies"):
            dist.verify(self.modified(change), "android-debug")


if __name__ == "__main__":
    unittest.main()
