"""Synthetic L1 SDK and L2 transport over USB to a local Shark build."""
import argparse
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile

PACKAGE = "com.detectany.online.test"
APK = Path("online-sdk/build/outputs/apk/androidTest/debug/online-sdk-debug-androidTest.apk")


def verify(serial, shark):
    def adb(*args, data=None):
        try:
            return subprocess.check_output(["adb", "-s", serial, *args], input=data, timeout=100)
        except subprocess.CalledProcessError as error:
            if "instrument" in args:
                print(error.output.decode(errors="replace"))
            raise

    def installed():
        return ("package:" + PACKAGE).encode() in adb(
            "shell", "pm", "list", "packages", PACKAGE).splitlines()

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

    if installed():
        raise RuntimeError("Refusing to replace an existing package")
    libs = shark / "http-service/build/install/http-service/lib"
    inputs = shark / "evaluation-service/src"
    secret = secrets.token_hex(64).encode("ascii")
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        subprocess.run(["javac", "-proc:none", "-cp", str(libs / "*"), "-d", tmp,
                        inputs / "testFixtures/java/com/detectany/fixture/OnlineProfile.java",
                        "tools/online-host/device/OnlineDeviceHost.java"], check=True)
        with subprocess.Popen(["java", "-cp", str(tmp) + os.pathsep + str(libs / "*"),
                               "OnlineDeviceHost", inputs / "test/resources/online", tmp],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as host:
            try:
                host.stdin.write(secret)
                host.stdin.flush()
                quick, full, size = struct.unpack(">III", host.stdout.read(12))
                if not (0 < quick <= 65535 and 0 < full <= 65535 and 0 < size <= 4096):
                    raise RuntimeError("Invalid TLS fixture")
                res = tmp / "res"
                (res / "raw").mkdir(parents=True)
                (res / "raw/shark_loopback.der").write_bytes(host.stdout.read(size))
                subprocess.run(["./gradlew", "--offline", "--quiet", "-PDA_ONLINE=true",
                                "-PDA_TLS_TEST_RES=" + str(res), ":online-sdk:assembleDebugAndroidTest"], check=True)
                sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
                aapt = max((sdk / "build-tools").glob("[0-9]*/aapt"), key=lambda p: int(p.parent.name.split(".")[0]))
                info = subprocess.check_output([aapt, "dump", "badging", APK], text=True)
                if not info.startswith("package: name='" + PACKAGE + "'"):
                    raise RuntimeError("Unexpected test package")
                if installed() or b"Success" not in adb("install", "-t", str(APK)):
                    raise RuntimeError("Test installation failed")
                try:
                    with ExitStack() as stack:
                        p1, p2 = [stack.enter_context(mapping(port)) for port in (quick, full)]
                        adb("shell", "run-as", PACKAGE, "mkdir", "-p", "files")
                        adb("shell", "-T", "run-as", PACKAGE, "tee", "files/fixture", data=secret)
                        output = adb("shell", "am", "instrument", "-w", "-e", "quick", p1,
                                     "-e", "full", p2, "-e", "class", "com.detectany.online.OnlineDeviceTest",
                                     PACKAGE + "/androidx.test.runner.AndroidJUnitRunner").decode()
                        print(output)
                        if "OK (1 test)" not in output:
                            raise RuntimeError("Synthetic check failed")
                finally:
                    adb("uninstall", PACKAGE)
                    if installed():
                        raise RuntimeError("Test package still present")
                host.stdin.write(b"\x01")
            finally:
                host.stdin.close()
                try:
                    host.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    host.kill()
                    raise
            if host.returncode:
                raise RuntimeError("Business results failed verification")
    print("L1 and L2 synthetic results matched once each. Test package removed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("--shark", type=Path, default=Path("shark"))
    args = parser.parse_args()
    verify(args.serial, args.shark)
