"""Check public documentation links without touching the actual Git index."""
import re
import unittest
from unittest.mock import patch

from check_public_docs import ROOT, _check_page


class PublicEntryPoints(unittest.TestCase):
    def test_downloads_and_checksums_share_one_release(self):
        # The development version may already be ahead of the signed release.
        releases = "https://github.com/lotty520/shark-android/releases"
        versions = set()
        for name in ("README.md", "README.zh-CN.md", "site/index.md", "site/build.md"):
            with self.subTest(page=name):
                page = (ROOT / name).read_text(encoding="utf-8")
                tags = set(re.findall(re.escape(releases) + r"/download/([^/\s]+)/", page))
                self.assertEqual(len(tags), 1)
                version = tags.pop()
                versions.add(version)
                for asset in (f"Shark-{version}.apk", "SHA256SUMS"):
                    self.assertIn(f"]({releases}/download/{version}/{asset})", page)
                self.assertIn(f"]({releases}/tag/{version})", page)
        self.assertEqual(len(versions), 1)

    def test_try_review_and_integrate_without_installing(self):
        guide = (ROOT / "online-sdk/README.md").read_text(encoding="utf-8")
        self.assertIn("## Evaluate the SDK locally", guide)
        for name in ("README.md", "README.zh-CN.md", "site/index.md"):
            with self.subTest(page=name):
                page = (ROOT / name).read_text(encoding="utf-8")
                self.assertIn("](https://shark.pvxhome.com/)", page)
                self.assertIn("online-sdk/README.md#evaluate-the-sdk-locally)", page)
                self.assertRegex(page, r"\]\((?:site/)?privacy\.md(?:#[^)]*)?\)")
                self.assertIn("template=device-report.yml", page)
                self.assertIn("template=feature-request.yml", page)


class RepositoryLinks(unittest.TestCase):
    def test_current_and_future_urls(self):
        for repo in ("Detect-Any", "shark-android"):
            for ref in ("main", "brand/shark-material3"):
                for kind, path, valid in [
                    ("blob", "online-sdk/README.md#build", True),
                    ("tree", "online-sdk/", True),
                    ("tree", "missing", False),
                    ("blob", "online-sdk/missing.md", False),
                    ("blob", "online-sdk/../%73hark/README.md", False),
                ]:
                    with self.subTest(repo=repo, ref=ref, path=path):
                        link = f"https://github.com/lotty520/{repo}/{kind}/{ref}/{path}"
                        with patch("check_public_docs._git", return_value=f"[SDK]({link})"):
                            errors = _check_page("README.md", {"online-sdk/README.md", "shark/README.md"})
                        self.assertEqual(not errors, valid)


if __name__ == "__main__":
    unittest.main()
