"""Record checked development artifacts. This report cannot authorize a release."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

from check_online_candidate import ROOT, VERSION, require
from check_public_artifacts import APP, APKS, android_tool, inspect

TEST_APK = f"{APP}/androidTest/debug/app-debug-androidTest.apk"


def verify_signer(path, expected):
    text = subprocess.check_output([android_tool("apksigner"), "verify", "--print-certs", path], text=True)
    actual = re.findall(r"^(?:Signer #\d+|V\d+ Signer:) certificate SHA-256 digest: ([a-fA-F0-9]{64})$", text, re.M)
    require([s.lower() for s in actual] == [expected], "Unexpected signing certificate")
    return expected


def debug_signer():
    home = Path(os.environ.get("ANDROID_USER_HOME", Path.home() / ".android"))
    cert = subprocess.check_output(["keytool", "-exportcert", "-alias", "androiddebugkey",
                                    "-keystore", home / "debug.keystore", "-storepass", "android"])
    return sha256(cert).hexdigest()


def revision(repo):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo)
    return {"base": git("rev-parse", "HEAD").decode().strip(),
            "dirty": bool(git("status", "--porcelain", "--untracked-files=normal"))}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def record(root, repository):
    inspect(root, repository)
    signer = debug_signer()
    signatures = {f: verify_signer(root / f, signer) for f in (f"{APP}/debug/app-debug.apk", TEST_APK)}
    files = {f: digest(root / f) for f in [*APKS, TEST_APK]}
    for f in repository.rglob("*"):
        if f.suffix in {".jar", ".aar", ".pom"}:
            files["maven/" + f.relative_to(repository).as_posix()] = digest(f)
    return {"runtime": VERSION, "artifactsSha256": files, "debugCertificatesSha256": signatures,
            "unsigned": [f for f in APKS if f.endswith("-unsigned.apk")], "releaseApproved": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "build/online-candidate.json")
    args = parser.parse_args()
    report = record(ROOT, args.repository)
    report["client"] = revision(ROOT)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("Recorded development build only. Release APKs remain unsigned.")
