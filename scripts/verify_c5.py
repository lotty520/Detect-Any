"""Verify C5 on one authorized Pixel 8. Run from the repo root after the pilot build."""
import argparse
import hashlib
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import zipfile

import tp_certify as tp

APP = "com.detectany.app"
PACKAGES = {
    APP: Path("app/build/outputs/apk/debug/app-debug.apk"),
    APP + ".test": Path("app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"),
}


def baseline(serial, model):
    tp.require(model == "Pixel 8", "Unapproved C5 model")
    gate = tp._lookup(serial, model)
    tp.require(gate is not None, "No approved profile")
    rows = [hit for hit in gate["mustHit"] if hit.startswith("app.")]
    tp.require(len(rows) == 3, "Expected three approved C5 rows")
    return ",".join(hit[:-3] + ":" + hit[-2] for hit in rows).encode("ascii")


def check_result(output, marker):
    statuses = re.findall(rb"^INSTRUMENTATION_STATUS: localCoverage=(.*)$", output, re.M)
    tp.require(statuses == [marker] and output.count(b"OK (1 test)") == 1
               and output.strip().endswith(b"INSTRUMENTATION_CODE: -1")
               and b"FAILURES" not in output, "Invalid C5 assertion result")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(serial):
    def adb(*args, data=None):
        try:
            return subprocess.check_output(["adb", "-s", serial, *args], input=data,
                                           stderr=subprocess.PIPE, timeout=120)
        except subprocess.SubprocessError:
            raise tp.InputError("ADB operation failed") from None

    def installed(pkg):
        paths = adb("shell", "pm", "path", pkg).decode().splitlines()
        tp.require(len(paths) == 1 and re.fullmatch(r"package:/[\w./=+~-]+/base\.apk", paths[0]),
                   "Expected one installed APK")
        path = paths[0][8:]
        content = adb("exec-out", "cat", path)
        tp.require(content.startswith(b"PK") and digest(content).encode() == adb(
            "shell", "sha256sum", path).split()[0], "Unreadable installed APK")
        return content

    def install(path):
        tp.require(b"Success" in adb("install", "-r", "-t", str(path)), "APK install failed")

    def run(mode, *options):
        return adb("shell", "am", "instrument", "-w", "-r", "-e", "class", APP + ".LocalAppCoverageTest",
                   "-e", "c5Mode", mode, *options, APP + ".test/androidx.test.runner.AndroidJUnitRunner")

    approved = baseline(serial, adb("shell", "getprop", "ro.product.model").decode().strip())
    checked = {pkg: digest(path.read_bytes()) for pkg, path in PACKAGES.items()}
    with zipfile.ZipFile(PACKAGES[APP]) as apk:
        tp.require(apk.read("assets/risk-apps.json") == Path("local/risk-apps.json").read_bytes(),
                   "C5 configuration mismatch")
    subprocess.run([sys.executable, "-B", "scripts/check_pilot_apks.py"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Keep original APKs private and available for recovery if a device disconnects.
    originals = {pkg: installed(pkg) for pkg in PACKAGES}
    backup = Path(tempfile.mkdtemp(prefix="c5-restore-"))
    for index, data in enumerate(originals.values()):
        (backup / f"{index}.apk").write_bytes(data)
    token = secrets.token_hex(16)
    cache = "cache/c5-" + token
    try:
        for pkg, path in PACKAGES.items():
            tp.require(digest(path.read_bytes()) == checked[pkg], "Build changed during verification")
            install(path)
        for pkg in PACKAGES:
            tp.require(digest(installed(pkg)) == checked[pkg], "Installed C5 build mismatch")
        print("Verified main and test SHA-256", *checked.values(), flush=True)
        check_result(run("empty"), b"empty queries=0 content=0")
        print("Empty control: zero calls", flush=True)
        missing = run("positive")
        tp.require(b"FAILURES!!!" in missing and b"Missing C5 token" in missing and b"localCoverage=" not in missing,
                   "Missing baseline was not rejected")
        print("Missing baseline rejected", flush=True)
        try:
            # Only a random file token goes through instrumentation arguments.
            adb("shell", "-T", "run-as", APP, "tee", cache, ">/dev/null", data=approved)
            result = run("positive", "-e", "c5Token", token)
            check_result(result, b"matched=3 expected=3")
            tp.require(all(row.split(b":")[0] not in result for row in approved.split(b",")),
                       "Unexpected C5 diagnostic")
            print("Positive control: matched 3/3", flush=True)
        finally:
            adb("shell", "run-as", APP, "rm", "-f", cache)
    finally:
        failed = False
        for index, (pkg, data) in enumerate(originals.items()):
            try:
                if installed(pkg) != data:
                    install(backup / f"{index}.apk")
                tp.require(installed(pkg) == data, "Restored build mismatch")
            except tp.InputError:
                failed = True
        tp.require(not failed, "Restore incomplete. Private c5-restore backup retained")
        for index in range(len(originals)):
            (backup / f"{index}.apk").unlink()
        backup.rmdir()
        print("Both originals restored and verified", *(digest(v) for v in originals.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    try:
        verify(parser.parse_args().serial)
    except tp.InputError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError, zipfile.BadZipFile, KeyError):
        sys.exit("C5 artifact or device check failed")
