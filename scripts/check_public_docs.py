"""Check public paths, staged text and documentation links in the Git index."""

import argparse
import zipfile
import pathlib
import posixpath
import re
import subprocess
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRIVATE = (
    "shark", "local", "agents.md", "docs", "openspec", "scripts/baselines",
    "scripts/tp-profiles", "scripts/tp-samples",
)
HAN = re.compile(
    r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff"
    r"\U00020000-\U0002fa1f\U00030000-\U0003347f]"
)
SIMPLIFIED_CHINESE = "app/src/main/res/values-b+zh+Hans/strings.xml"
SDK_SIMPLIFIED_CHINESE = "app/src/sdkScan/res/values-b+zh+Hans/strings.xml"
REVIEW_TRANSLATION = "online-sdk/src/main/res/values-b+zh+Hans/shark_review.xml"
CHINESE_DOCS = {
    "README.md": "README.zh-CN.md",

}
TRANSLATION = re.compile(
    r'\s*(?:<string name="[a-z0-9_]+">[^<>]*</string>'
    r'|<item quantity="other">[^<>]*</item>)\s*'
)


def _translation(path: str, line: str) -> bool:
    """Allow localized pages, their language links and Android translation values."""
    if path in CHINESE_DOCS.values() or path == "site/privacy.md":
        return True
    if path in CHINESE_DOCS:
        target = posixpath.basename(CHINESE_DOCS[path])
        return line == f"English · [\u7b80\u4f53\u4e2d\u6587]({target})"
    return path in (SIMPLIFIED_CHINESE, SDK_SIMPLIFIED_CHINESE, REVIEW_TRANSLATION) and TRANSLATION.fullmatch(line) is not None


LINK = re.compile(r"\]\(\s*<?([^\s)>]+)")
# Verify GitHub file links during the repository transition, including the delivery branch.
REPO_PATH = re.compile(
    r"^/lotty520/(?:Detect-Any|shark-android)/(blob|tree)/(?:main|brand/shark-material3)/(.*)$",
    re.IGNORECASE,
)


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
            repo_file = REPO_PATH.match(url.path) if url.hostname == "github.com" else None
            if repo_file:
                target = repo_file[2]
            elif url.scheme or url.netloc or not url.path:
                continue
            else:
                target = posixpath.join(posixpath.dirname(path), url.path)
            target = posixpath.normpath(urllib.parse.unquote(target))
            directory = repo_file and repo_file[1] == "tree"
            exists = any(f.startswith(target + "/") for f in files) if directory else target in files
            if _private(target) or not exists:
                errors.append(f"{where} link must point to a public file")
    return errors


def main() -> int:
    """Check tracked text, including source comments and test fixtures."""
    files = set(_git("ls-files", "-z").split("\0")) - {""}
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk", type=pathlib.Path, action="append", default=[])
    args = parser.parse_args()
    errors = []
    retired = ("data/signature/", "db/", "core/engine/", "core/rules/", "collectors/",
               "protocol/strategy-engine/", "protocol/admission/", "protocol/evaluation-service/",
               "protocol/formatter-engine/", "protocol/engine-model/", "tools/sigdb/")
    for path in files:
        if path.startswith(retired) or path.endswith(("bundled.json", "AttestationVerifier.kt", "ScoreModel.kt")):
            errors.append(f"{path} server or retired content")
    for apk in args.apk:
        with zipfile.ZipFile(apk) as archive:
            names = archive.namelist()
            if any(name.endswith(("bundled.json", ".pem", ".key", ".jks", ".pb")) for name in names
                   if name.startswith("assets/")):
                errors.append(f"{apk} unexpected asset")
            if "assets/observation-inputs.json" in names:
                errors.append(f"{apk} retired observation asset")
            classes = [name for name in names if re.fullmatch(r"classes[0-9]*[.]dex", name)]
            if not classes:
                errors.append(f"{apk} missing DEX")
            for dex in classes:
                body = archive.read(dex)
                for symbol in (b"Lcom/detectany/engine/", b"Lcom/detectany/core/engine/",
                               b"Lcom/detectany/core/rules/", b"Lcom/detectany/data/signature/",
                               b"Lcom/detectany/feature/attestation/", b"Lcom/detectany/evaluation/"):
                    if symbol in body:
                        errors.append(f"{apk} includes forbidden {symbol!r}")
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
