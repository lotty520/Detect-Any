"""Check the staged public documentation without reading local-only files."""

import pathlib
import posixpath
import re
import subprocess
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRIVATE = (
    "agents.md", "docs", "openspec", "scripts/baselines",
    "scripts/tp-profiles", "scripts/tp-samples",
)
HAN = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
LINK = re.compile(r"\]\(\s*<?([^\s)>]+)")
REPO = "https://github.com/lotty520/Detect-Any/"


def _git(*args: str) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=ROOT, encoding="utf-8"
    )


def _private(path: str) -> bool:
    key = path.casefold()
    return any(key == item or key.startswith(item + "/") for item in PRIVATE)


def _check_page(path: str, files: set[str]) -> list[str]:
    errors = []
    body = _git("show", ":" + path)
    for number, line in enumerate(body.splitlines(), 1):
        where = f"{path}:{number}"
        if HAN.search(line):
            errors.append(f"{where} use English in public documentation")
        if "blob/main/docs/" in line or "blob/main/openspec/" in line:
            errors.append(f"{where} remove the link to internal material")
        for link in LINK.findall(line):
            url = urllib.parse.urlsplit(link)
            if link.startswith((REPO + "blob/main/", REPO + "tree/main/")):
                target = link.split("/main/", 1)[1].split("#", 1)[0]
            elif url.scheme or url.netloc or not url.path:
                continue
            else:
                target = posixpath.join(posixpath.dirname(path), url.path)
            target = posixpath.normpath(urllib.parse.unquote(target))
            if _private(target) or target not in files:
                errors.append(f"{where} link must point to a public file")
    return errors


def main() -> int:
    """Reject private paths, missing public guides and broken local links."""
    files = set(_git("ls-files", "-z").split("\0")) - {""}
    errors = []
    if any(_private(path) for path in files):
        errors.append("Local-only files are staged. Check the Git index.")
    for page in ("README.md", "CONTRIBUTING.md", "site/index.md", "mkdocs.yml"):
        if page not in files:
            errors.append(f"Missing public file {page}")
    for path in sorted(files):
        if _private(path):
            continue
        if path.lower().endswith(".md") or path == "mkdocs.yml":
            errors.extend(_check_page(path, files))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Public documentation checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
