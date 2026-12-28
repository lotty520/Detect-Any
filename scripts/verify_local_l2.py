"""Run the isolated Android L2 reader checks on one explicit device."""
import argparse
import os
from pathlib import Path
import re
import subprocess

PACKAGE = "com.detectany.sdk.test"
APK = Path("collector-sdk/build/outputs/apk/androidTest/debug/collector-sdk-debug-androidTest.apk")


def check_summary(output):
    """Only print the counters emitted by this test. Ignore unrelated runner output."""
    items = list(re.finditer(r"L2 item=(\d+) round=(\d+) readUs=\d+ status=(OK|PARTIAL|FAILED|PERMISSION_DENIED) "
                             r"resolved=(NA|\d+/\d+) gaps=([A-Z_]+(?:=\d+)?(?:,[A-Z_]+=\d+)*)(?=\s*$)",
                             output, re.M))
    totals = list(re.finditer(r"L2 round=(\d+) complete=(\d+) partial=(\d+) missing=(\d+) "
                              r"payloads=(\d+) bytes=\d+ localUs=\d+(?=\s*$)", output, re.M))
    if "OK (1 test)" not in output or [r[1] for r in totals] != ["1", "2"] or len(items) != 24:
        raise RuntimeError("Incomplete L2 reader check")
    for total in totals:
        number, complete, partial, missing, payloads = total.groups()
        rows = [row for row in items if row[2] == number]
        if [int(row[1]) for row in rows] != [1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 100]:
            raise RuntimeError("Missing, reordered or duplicate source")
        for row in rows:
            _, _, status, fraction, gaps = row.groups()
            if fraction == "NA":
                if status not in ("FAILED", "PERMISSION_DENIED") or gaps == "NONE" or "=" in gaps:
                    raise RuntimeError("Unexpected gap state")
                continue
            resolved, planned = map(int, fraction.split("/"))
            expected = "FAILED" if not resolved else "OK" if resolved == planned else "PARTIAL"
            lost = sum(map(int, re.findall(r"=(\d+)", gaps)))
            if (planned < 1 or status != expected or (status == "OK") != (gaps == "NONE")
                    or resolved + lost != planned):
                raise RuntimeError("Invalid sub-item coverage")
        ok = sum(row[3] == "OK" for row in rows)
        some = sum(row[3] == "PARTIAL" for row in rows)
        bodies = sum(row[4] != "NA" for row in rows)
        if (ok, some, len(rows)-ok-some, bodies) != tuple(map(int, (complete, partial, missing, payloads))):
            raise RuntimeError("Per-source counts disagree with the round")
        for row in rows:
            print(row[0])
        print(total[0])


def verify(serial, c5_audit=False):
    def adb(*args):
        return subprocess.check_output(["adb", "-s", serial, *args], text=True, timeout=120)

    def installed():
        return "package:" + PACKAGE in adb("shell", "pm", "list", "packages", PACKAGE).splitlines()

    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
    tools = max((sdk / "build-tools").glob("[0-9]*/aapt"), key=lambda p: int(p.parent.name.split(".")[0])).parent
    info = subprocess.check_output([tools / "aapt", "dump", "badging", APK], text=True)
    if (not info.startswith("package: name='" + PACKAGE + "'") or "targetSdkVersion:'35'" not in info
            or "android.permission.INTERNET" in info):
        raise RuntimeError("Unexpected test APK or network permission")
    subprocess.run([tools / "zipalign", "-c", "-P", "16", "4", APK], check=True)
    if installed():
        raise RuntimeError("Refusing to replace an existing package")
    if "Success" not in adb("install", "-t", str(APK)):
        raise RuntimeError("Installation failed")
    try:
        out = adb("shell", "am", "instrument", "-w", "-e", "c5Audit", str(c5_audit).lower(),
                  "-e", "class", "com.detectany.online.LocalFullDeviceTest",
                  PACKAGE + "/androidx.test.runner.AndroidJUnitRunner")
        if c5_audit and out.count("C5 query=0 signing=0 content=0") != 1:
            raise RuntimeError("Missing C5 audit")
        check_summary(out)
        if c5_audit:
            print("C5 query=0 signing=0 content=0")
    finally:
        adb("uninstall", PACKAGE)
        if installed():
            raise RuntimeError("Test package still present")
        print("Removed local test package")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("--c5-audit", action="store_true")
    args = parser.parse_args()
    verify(args.serial, args.c5_audit)
