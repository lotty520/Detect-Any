"""Check public paths, staged text and documentation links in the Git index."""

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
HAN = re.compile(
    r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff"
    r"\U00020000-\U0002fa1f\U00030000-\U0003347f]"
)
SIMPLIFIED_CHINESE = "app/src/main/res/values-b+zh+Hans/strings.xml"
SDK_SIMPLIFIED_CHINESE = "app/src/sdkScan/res/values-b+zh+Hans/strings.xml"
CHINESE_DOCS = {
    "README.md": "README.zh-CN.md",
    "site/detection.md": "site/detection.zh-CN.md",
}
TRANSLATION = re.compile(
    r'\s*(?:<string name="[a-z0-9_]+">[^<>]*</string>'
    r'|<item quantity="other">[^<>]*</item>)\s*'
)


def _translation(path: str, line: str) -> bool:
    """Allow localized pages, their language links and Android translation values."""
    if path in CHINESE_DOCS.values():
        return True
    if path in CHINESE_DOCS:
        target = posixpath.basename(CHINESE_DOCS[path])
        return line == f"**English** | [\u7b80\u4f53\u4e2d\u6587]({target})"
    return path in (SIMPLIFIED_CHINESE, SDK_SIMPLIFIED_CHINESE) and TRANSLATION.fullmatch(line) is not None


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
    """Check tracked text, including source comments and test fixtures."""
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
        if HAN.search(path):
            errors.append(f"{path} use an English file name")
        if path.lower().endswith(".md") or path == "mkdocs.yml":
            errors.extend(_check_page(path, files))
    # Scan staged text in one Git invocation. -I skips binary assets and
    # -z separates the path and line number without quoting Unicode names.
    lines = _git("grep", "--cached", "-Inz", "-e", ".") if files else ""
    for match in re.finditer(r"([^\0]+)\0(\d+)\0([^\n]*)\n", lines):
        path, number, line = match.groups()
        if HAN.search(line) and not _private(path) and not _translation(path, line):
            errors.append(f"{path}:{number} use English in tracked text")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Public source and documentation checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
