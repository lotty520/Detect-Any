"""Check public documentation links without touching the actual Git index."""
import unittest
from unittest.mock import patch

from check_public_docs import _check_page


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
