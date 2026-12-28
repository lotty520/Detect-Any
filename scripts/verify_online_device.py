"""Synthetic USB checks by default. Real-device input requires an explicit local mode."""
import argparse
import hashlib
import json
import online_bench
import re
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import zipfile


def check_candidate(shark, rc2=False):
    root = Path("build/online-repository/com/detectany")
    rc = "1.0.0-online-rc2" if rc2 else "1.0.0-online-rc3"
    pilot = "1.0.0-pilot"
    expected = {
        root / f"online-sdk/{rc}/online-sdk-{rc}.aar":
            "fd13900f6a58b2a82f02d5a99cf439788de441a5f8f7696a3bdc4cc0199dbb51" if rc2 else
            "c643c3df5e0739478a95867f79a0686bd22b31aced70c4a4ac5b863c2ea547fe",
        root / f"native-platform/{rc}/native-platform-{rc}.aar":
            "b32a85f44808af68bca5b20e85a77a17e747455cc533a6b5c60d26e690f8ac9a",
        root / f"collector-runtime/{pilot}/collector-runtime-{pilot}.jar":
            "cf4137c86b40fd732a5736fe3be244a272a93509a6eee9b96b3601f07ed76cb3",
        root / f"wire/{pilot}/wire-{pilot}.jar":
            "67afe6e4c31372edc9cac6964bc2d9f8e7b046b270f1affbdd28a4166a855273",
        shark / f"http-service/build/install/http-service/lib/wire-{pilot}.jar":
            "896d1c99e47e14b46f41591619531486df7dc9e036e75c697dad36483ee3473c",
    }
    for path, digest in expected.items():
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise RuntimeError("Candidate changed. Review artifacts and R8 bindings before running.")


def local_counts(output, tier="L1"):
    rows = re.findall(r"RC3 " + tier + r" coverage=(\d+(?:,\d+){4}) us=(\d+(?:,\d+){5,6})(?=\s*$)", output, re.M)
    if len(rows) != 1:
        raise RuntimeError("Missing or repeated local receipt")
    counts, times = [list(map(int, row.split(","))) for row in rows[0]]
    if (sum(counts) != (4 if tier == "L1" else 12) or sum(counts[:2]) == 0
            or len(times) != (7 if tier == "L1" else 6) or sum(times[:5]) != times[5]):
        raise RuntimeError("Inconsistent receipt")
    return counts, times


def synthetic_timings(output, version="RC3"):
    rows = re.findall(r"(RC[23]) (L[12]) bytes=(\d+) transportUs=(\d+)", output)
    if [row[:2] for row in rows] != [(version, "L1"), (version, "L2")]:
        raise RuntimeError("Missing candidate timing")
    return "\n".join(f"{v} {name} bytes={size} transportUs={elapsed}" for v, name, size, elapsed in rows)


def verify(serial, shark, candidate=False, local_l1=False, local_l2=False, benchmark=False, *, rc2=False):
    if rc2 and not candidate:
        raise ValueError("Historical binary requires synthetic candidate mode")
    version = "RC2" if rc2 else "RC3"
    if sum((candidate, local_l1, local_l2)) > 1:
        raise ValueError("Choose one device test mode")
    tier = "L1" if local_l1 else "L2" if local_l2 else None
    mode = "local-" + tier.lower() if tier else None
    if benchmark and not tier:
        raise ValueError("Benchmark requires an expressly authorized local tier")
    if tier:
        candidate = True
        if shark.resolve() != Path("shark").resolve():
            raise ValueError("Only the local Shark checkout is approved")
    if candidate:
        check_candidate(shark, rc2)
        package = "com.detectany.candidate.test"
        test = "com.detectany.candidate." + ("LocalL1Test" if local_l1 else "CandidateTest")
        if local_l2:
            test = "com.detectany.online.LocalL2Test"
        apk = Path("tools/online-host/device/build/outputs/apk/androidTest/release/device-release-androidTest.apk")
    else:
        package = "com.detectany.online.test"
        test = "com.detectany.online.OnlineDeviceTest"
        apk = Path("online-sdk/build/outputs/apk/androidTest/debug/online-sdk-debug-androidTest.apk")

    def adb(*args, data=None):
        try:
            return subprocess.check_output(["adb", "-s", serial, *args], input=data, timeout=100)
        except subprocess.CalledProcessError as error:
            if not candidate and "instrument" in args:
                print(error.output.decode(errors="replace"))
            raise

    def installed():
        return ("package:" + package).encode() in adb(
            "shell", "pm", "list", "packages", package).splitlines()

    @contextmanager
    def fixture(payload):
        if not candidate:
            adb("shell", "run-as", package, "mkdir", "-p", "files")
            adb("shell", "-T", "run-as", package, "tee", "files/fixture", ">/dev/null", data=payload)
            yield []
            return
        nonce = secrets.token_hex(16)
        directory = "/data/local/tmp/da-" + nonce
        path = directory + "/fixture"
        adb("shell", "mkdir", "-m", "700", directory)
        try:
            adb("shell", "-T", "umask 077 && cat > " + path, data=payload)
            if adb("shell", "stat", "-c", "%a", path).strip() != b"600":
                raise RuntimeError("Unexpected test file access")
            yield ["-e", "nonce", nonce]
        finally:
            adb("shell", "rm", "-f", path)
            adb("shell", "rmdir", directory)
            adb("shell", "test", "!", "-e", directory)

    @contextmanager
    def mapping(port):
        # Use distinct explicit names for both listeners. Two tcp:0 registrations
        # can collide in adb's reverse allowlist even when it reports distinct ports.
        device = str(port)
        pair = [f"tcp:{device}", f"tcp:{port}"]
        adb("reverse", "--no-rebind", *pair)
        try:
            if not any(line.split()[-2:] == pair for line in adb("reverse", "--list").decode().splitlines()):
                raise RuntimeError("Missing USB mapping")
            yield device
        finally:
            if any(line.split()[-2:] == pair for line in adb("reverse", "--list").decode().splitlines()):
                adb("reverse", "--remove", pair[0])

    binding = b""
    if tier:
        if not adb("get-devpath").startswith(b"usb:"):
            raise RuntimeError("Local collection requires a USB device")
        model = adb("shell", "getprop", "ro.product.model").decode().strip()
        if model not in ("Pixel 8", "23124RN87C"):
            raise RuntimeError("Unexpected local device")
        if local_l2:
            from local_l2_profile import profile
            binding = profile(model, int(adb("shell", "getprop", "ro.build.version.sdk")))
    if installed():
        raise RuntimeError("Refusing to replace an existing package")
    libs = shark / "http-service/build/install/http-service/lib"
    inputs = shark / "evaluation-service/src"
    secret = secrets.token_hex(32 * 220 if benchmark else 32 if tier else 64).encode("ascii")
    rows = []
    if benchmark:
        target = Path("openspec/changes/verify-online-collection-release") / (
            "d5-" + ("pixel" if model == "Pixel 8" else "redmi") + "-" + tier + ".json")
        if target.exists():
            raise RuntimeError("Existing evidence. Do not repeat a completed benchmark.")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        sources = online_bench.instrument(shark, tmp) if benchmark else ["tools/online-host/device/Bench.java"]
        subprocess.run(["javac", "-proc:none", "-cp", str(libs / "*"), "-d", tmp,
                        inputs / "testFixtures/java/com/detectany/fixture/OnlineProfile.java",
                        "tools/online-host/device/OnlineDeviceHost.java",
                        "tools/online-host/device/LocalProfile.java", *sources], check=True)
        with subprocess.Popen(["java", "-cp", str(tmp) + os.pathsep + str(libs / "*"),
                               "OnlineDeviceHost", inputs / "test/resources/online", tmp,
                               *([mode] if mode else []), *(["benchmark"] if benchmark else [])],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as host:
            try:
                host.stdin.write(secret + binding)
                host.stdin.flush()
                quick, full, size = struct.unpack(">III", host.stdout.read(12))
                if not (0 < quick <= 65535 and (full == 0 if tier else 0 < full <= 65535) and 0 < size <= 4096):
                    raise RuntimeError("Invalid TLS fixture")
                res = tmp / "res"
                (res / "raw").mkdir(parents=True)
                (res / "raw/shark_loopback.der").write_bytes(host.stdout.read(size))
                if candidate:
                    subprocess.run(["./gradlew", "--offline", "--quiet", "-p", "tools/online-host",
                                    "-PDA_ROLLBACK_RC2=" + str(rc2).lower(),
                                    *(["-PDA_LOCAL_TIER=" + tier] if tier else []),
                                    "-PDA_CANDIDATE_TLS_RES=" + str(res), ":device:assembleReleaseAndroidTest"],
                                   check=True)
                    check_candidate(shark, rc2)
                    with zipfile.ZipFile(apk) as package_file:
                        dex = b"".join(package_file.read(n) for n in package_file.namelist() if n.endswith(".dex"))
                        for name in ("LocalL1Test", "LocalL2Test", "CandidateTest"):
                            if ((name + ";").encode() in dex) != test.endswith("." + name):
                                raise RuntimeError("Unexpected harness mode")
                        if local_l2:
                            from local_l2_profile import DIGEST
                            if hashlib.sha256(package_file.read("assets/bundled.json")).hexdigest() != DIGEST:
                                raise RuntimeError("Public table mismatch")
                            libraries = {n for n in package_file.namelist() if n.endswith(".so")}
                            if libraries != {f"lib/{abi}/lib{lib}.so" for abi in ("arm64-v8a", "armeabi-v7a")
                                             for lib in ("local_smaps", "detectany_native")}:
                                raise RuntimeError("Unexpected local native dependency")
                    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
                    print(version, "harness SHA-256", digest, flush=True)
                else:
                    subprocess.run(["./gradlew", "--offline", "--quiet", "-PDA_ONLINE=true",
                                    "-PDA_TLS_TEST_RES=" + str(res), ":online-sdk:assembleDebugAndroidTest"], check=True)
                sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
                aapt = max((sdk / "build-tools").glob("[0-9]*/aapt"), key=lambda p: int(p.parent.name.split(".")[0]))
                subprocess.run([aapt.parent / "zipalign", "-c", "-P", "16", "4", apk], check=True)
                info = subprocess.check_output([aapt, "dump", "badging", apk], text=True)
                if not info.startswith("package: name='" + package + "'"):
                    raise RuntimeError("Unexpected test package")
                if candidate and "application-debuggable" in info:
                    raise RuntimeError("Expected a non-debuggable test harness")
                if installed() or b"Success" not in adb("install", "-t", str(apk)):
                    raise RuntimeError("Test installation failed")
                try:
                    with ExitStack() as stack:
                        p1 = stack.enter_context(mapping(quick))
                        extra = ["-e", "mode", mode] if tier else [
                            "-e", "full", stack.enter_context(mapping(full))]
                        for run in range(20 if benchmark else 1):
                            load = "busy" if run % 2 else "idle"
                            payload = secret[704*run:704*(run+1)] if benchmark else secret
                            with fixture(payload) as options:
                                if benchmark:
                                    options += ["-e", "load", load]
                                output = adb("shell", "am", "instrument", "-w", *options, "-e", "quick", p1,
                                             *extra, "-e", "class", test,
                                             package + "/androidx.test.runner.AndroidJUnitRunner").decode()
                                if output.count("OK (1 test)") != 1 or "FAILURES" in output:
                                    if not candidate:
                                        print(output)
                                    else:
                                        print("Completed counters", len(re.findall(r"RC3 L[12] (?:coverage|failure)=", output)))
                                        print(re.findall(r"(?:[A-Za-z]+(?:Error|Exception)|(?:CandidateTest|LocalL[12]Test|UsbBatch)\.(?:java|kt):\d+)", output))
                                    raise RuntimeError("Device check failed")
                                if benchmark:
                                    rows.extend(online_bench.parse_batch(output, tier, local_counts))
                                    print(tier, load, len(rows), "attempts", sum("failure" in r for r in rows), "failures", flush=True)
                                elif tier:
                                    counts, times = local_counts(output, tier)
                                elif candidate:
                                    print(synthetic_timings(output, version))
                                else:
                                    print(output)
                finally:
                    adb("uninstall", package)
                    if installed():
                        raise RuntimeError("Test package still present")
                host.stdin.write(b"\x01")
                host.stdin.flush()
                if benchmark:
                    counters = host.stdout.read()
            finally:
                host.stdin.close()
                try:
                    host.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    host.kill()
                    raise
            if host.returncode:
                raise RuntimeError("Business results failed verification")
    if benchmark:
        record = online_bench.finish(rows, counters, tier)
        with target.open("x") as out:
            json.dump(dict(record, harness=digest), out, separators=(",", ":"))
        print(tier, "Verified D5 counters", len(rows))
    elif tier:
        print(tier, "businessCallbacks=1", "SDK=1" if local_l1 else "testBinding=1", "coverage", counts, "timesUs", times)
    else:
        print("L1 and L2 synthetic results matched once each. Test package removed.")


def rollback(serial, shark):
    """Explicit synthetic replacement, with original app and USB state preserved at both boundaries."""
    def adb(*args):
        return subprocess.check_output(["adb", "-s", serial, *args], timeout=15, text=True).strip()

    def baseline():
        if not adb("get-devpath").startswith("usb:"):
            raise RuntimeError("Rollback requires USB")
        for package, artifact in (
                ("com.detectany.app", "debug/app-debug.apk"),
                ("com.detectany.app.test", "androidTest/debug/app-debug-androidTest.apk")):
            installed = adb("shell", "pm", "path", package)
            if not re.fullmatch(r"package:/data/app/[\w./=+~-]+/base\.apk", installed):
                raise RuntimeError("Expected a single installed diagnostic APK")
            actual = adb("shell", "sha256sum", installed[8:]).split()[0]
            local = Path("app/build/outputs/apk") / artifact
            if actual != hashlib.sha256(local.read_bytes()).hexdigest():
                raise RuntimeError("Diagnostic package differs from the certified build")
        if "package:com.detectany.candidate.test" in adb(
                "shell", "pm", "list", "packages", "com.detectany.candidate.test").splitlines():
            raise RuntimeError("Candidate still installed")
        return sorted(adb("reverse", "--list").splitlines())

    check_candidate(shark)
    check_candidate(shark, True)
    original = baseline()
    for previous in (False, True):
        try:
            verify(serial, shark, candidate=True, rc2=previous)
        finally:
            if baseline() != original:
                raise RuntimeError("USB mappings changed")
        print("Original packages and mappings verified.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("--shark", type=Path, default=Path("shark"))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--candidate", action="store_true", help="Test the pinned RC3 release artifacts")
    modes.add_argument("--rollback", action="store_true", help="Run synthetic RC3, stop it, then verify RC2")
    modes.add_argument("--local-l1", action="store_true", help="One authorized L1 collection to USB loopback")
    modes.add_argument("--local-l2", action="store_true", help="One separately authorized L2 USB test binding")
    parser.add_argument("--benchmark", action="store_true", help="20 x 11 separately authorized USB attempts")
    args = parser.parse_args()
    if args.rollback:
        if args.benchmark:
            parser.error("Rollback is synthetic-only")
        rollback(args.serial, args.shark)
    else:
        verify(args.serial, args.shark, args.candidate, args.local_l1, args.local_l2, args.benchmark)
