"""Run the isolated synthetic TLS check on one explicitly selected USB device."""
import argparse
import os
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile

PACKAGE = "com.detectany.transport.test"
APK = Path("shark-transport/build/outputs/apk/androidTest/debug/shark-transport-debug-androidTest.apk")


def run_device(serial, consumer):
    def adb(*args, data=None):
        result = subprocess.run(["adb", "-s", serial, *args], check=True, input=data,
                                stdout=subprocess.PIPE if data is None else subprocess.DEVNULL)
        return result.stdout.decode().strip() if data is None else None

    if "package:" + PACKAGE in adb("shell", "pm", "list", "packages", PACKAGE).splitlines():
        raise RuntimeError("Refusing to replace an existing test package")
    libs = consumer.resolve() / "host/build/install/pilot-host/lib"
    if not (libs / "shark-http-service.jar").is_file():
        raise RuntimeError("Provide a verified HTTPS consumer directory")
    secret = secrets.token_bytes(32)
    with subprocess.Popen(["java", "-cp", str(libs / "*"), "com.detectany.demo.TlsHost"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as host:
        try:
            host.stdin.write(secret)
            host.stdin.flush()
            port, size = struct.unpack(">II", host.stdout.read(8))
            if not (0 < port <= 65535 and 0 < size <= 4096):
                raise RuntimeError("Invalid TLS fixture")
            with tempfile.TemporaryDirectory() as tmp:
                raw = Path(tmp) / "raw"
                raw.mkdir()
                (raw / "shark_loopback.der").write_bytes(host.stdout.read(size))
                subprocess.run(["./gradlew", "--offline", "--quiet", "-PDA_PILOT=true",
                                "-PDA_TLS_TEST_RES=" + tmp, ":shark-transport:assembleDebugAndroidTest"], check=True)
            sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
            tools = max((p for p in (sdk / "build-tools").iterdir() if p.name[0].isdigit()),
                        key=lambda p: int(p.name.split(".")[0]))
            info = subprocess.check_output([tools / "aapt", "dump", "badging", APK], text=True)
            if not info.startswith("package: name='" + PACKAGE + "'"):
                raise RuntimeError("Unexpected test package")
            print("Installing isolated transport test", flush=True)
            print(adb("install", "-t", str(APK)), flush=True)
            try:
                for attempt in range(2):
                    remote = adb("reverse", "--no-rebind", "tcp:0", f"tcp:{port}")
                    if not remote.isdigit():
                        raise RuntimeError("Expected an ephemeral reverse mapping")

                    def mapped():
                        return any(row.split()[-2:] == [f"tcp:{remote}", f"tcp:{port}"]
                                   for row in adb("reverse", "--list").splitlines())

                    try:
                        adb("shell", "run-as", PACKAGE, "mkdir", "-p", "files")
                        adb("shell", "-T", "run-as", PACKAGE, "tee", "files/fixture", data=secret.hex().encode())
                        output = adb("shell", "am", "instrument", "-w", "-e", "port", remote, "-e", "class",
                                     "com.detectany.demo.TransportDeviceTest",
                                     PACKAGE + "/androidx.test.runner.AndroidJUnitRunner")
                        print(output)
                        if "OK (1 test)" not in output:
                            raise RuntimeError("Device TLS check failed")
                        break
                    except subprocess.CalledProcessError:
                        # A restarted adb daemon drops reverse mappings. Never retry a test assertion.
                        if attempt or mapped():
                            raise
                        print("Lost USB mapping, restarting the synthetic test once", flush=True)
                    finally:
                        if mapped():
                            adb("reverse", "--remove", f"tcp:{remote}")
            finally:
                print("Removed test package", adb("uninstall", PACKAGE))
        finally:
            host.stdin.close()
            try:
                host.wait(timeout=8)
            except subprocess.TimeoutExpired:
                host.kill()
                raise
        if host.returncode:
            raise RuntimeError("Test service failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("consumer", type=Path)
    args = parser.parse_args()
    run_device(args.serial, args.consumer)
