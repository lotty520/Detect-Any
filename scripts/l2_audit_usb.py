"""M5 single-use local comparison. Default invocation only builds the isolated temporary host."""
from collections import Counter
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
from uuid import UUID
import zipfile

from check_l2_attribution import SHARK, TEST, LIB, scoring, read, evaluation, replace
from l2_audit_batch import FIELDS, GROUPS, MODES, OUTCOMES, Group, Reply, Scope, Permit, ledger, require
from local_l2_profile import DIGEST, profile
from verify_online_device import check_candidate

PACKAGE = "com.detectany.candidate.test"
MODEL = "23124RN87C"
APK = TEST.parent / "build/outputs/apk/androidTest/release/device-release-androidTest.apk"
RECORD = Path("openspec/changes/diagnose-redmi-l2-risk-codes")
BATCH = UUID("51a63d21-9a56-4234-91c7-1c2830f483eb")
EXPIRY = 1798435994
TIER = "redmi-l2-m5-usb"


def quiet(*args, timeout=30):
    return subprocess.run(args, capture_output=True, timeout=timeout, check=True).stdout


def prepare(tmp):
    check_candidate(SHARK)
    require(hashlib.sha256((LIB / "strategy-engine-1.0.0-pilot.jar").read_bytes()).hexdigest() ==
            "3bd040231309c6f3999ae8e039e030ac7f6b4fa39f556eaa47c800b35d43155f")
    require(hashlib.sha256((LIB / "evaluation-service-1.0.0-pilot.jar").read_bytes()).hexdigest() ==
            "132bdc7060855c2bb7f1e83cb16f2fe4a130e5f968867047e069dfcd88cd814f")
    host = (TEST.parent / "OnlineDeviceHost.java").read_text()
    require(host.count("bench.Bench.") == 3)
    host = replace(host.replace("bench.Bench.", "com.detectany.engine.AuditSession."),
                   ('args[3].equals("benchmark")', 'args[3].equals("audit")'),
                   ('if (batch) com.detectany.engine.AuditSession.report();',
                    'if (batch) { /* snapshot after shutdown */ }'),
                   ('            return;\n        }\n        byte[] b =', '            if (batch) com.detectany.engine.AuditSession.report();\n            return;\n        }\n        byte[] b ='))
    observer = replace(evaluation(), ("return inspect(bytes, false).value();", """var done = inspect(bytes, true);
        AuditSession.consumed(done);
        return done.value();"""))
    for name, src in (("OnlineDeviceHost", host), ("OnlineEvaluation", observer),
                      ("Scoring", scoring()), ("FullStrategy", read("FullStrategy"))):
        (tmp / (name + ".java")).write_text(src)
    quiet("javac", "--release", "17", "-proc:none", "-cp", str(LIB / "*"), "-d", tmp,
          *tmp.glob("*.java"), TEST / "RiskAudit.java", TEST / "AuditSession.java",
          TEST.parent / "LocalProfile.java",
          SHARK / "evaluation-service/src/testFixtures/java/com/detectany/fixture/OnlineProfile.java")


@contextmanager
def listener(tmp, keys, binding):
    with subprocess.Popen(["java", "-cp", str(tmp) + os.pathsep + str(LIB / "*"), "OnlineDeviceHost",
                           tmp, tmp, "local-l2", "audit"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as server:
        try:
            server.stdin.write(b"".join(keys) + binding)
            server.stdin.flush()
            port, other, size = struct.unpack(">III", server.stdout.read(12))
            require(1024 <= port <= 65535 and other == 0 and 0 < size <= 4096)
            resource = tmp / "res/raw/shark_loopback.der"
            resource.parent.mkdir(parents=True)
            cert = server.stdout.read(size)
            require(len(cert) == size)
            resource.write_bytes(cert)
            yield server, port
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                raise


def report(server):
    server.stdin.write(b"\x01")
    server.stdin.flush()
    lines = server.stdout.read().decode("ascii").splitlines()
    require(server.wait(timeout=10) == 0 and len(lines) == 6)
    return lines


def build(tmp):
    quiet("./gradlew", "--offline", "--quiet", "-p", "tools/online-host", "-PDA_LOCAL_TIER=L2",
          "-PDA_RISK_AUDIT=true", "-PDA_CANDIDATE_TLS_RES=" + str(tmp / "res"),
          ":device:assembleReleaseAndroidTest", timeout=200)
    check_candidate(SHARK)
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
    tools = max((sdk / "build-tools").glob("[0-9]*/aapt"), key=lambda p: int(p.parent.name.split(".")[0])).parent
    quiet(tools / "zipalign", "-c", "-P", "16", "4", APK)
    info = quiet(tools / "aapt", "dump", "badging", APK).decode()
    require(info.startswith("package: name='" + PACKAGE + "'") and "application-debuggable" not in info)
    with zipfile.ZipFile(APK) as apk:
        require(hashlib.sha256(apk.read("assets/bundled.json")).hexdigest() == DIGEST)
        require(apk.read("res/raw/shark_loopback.der") == (tmp / "res/raw/shark_loopback.der").read_bytes())
        require({n for n in apk.namelist() if n.endswith(".so")} ==
                {f"lib/{abi}/lib{lib}.so" for abi in ("arm64-v8a", "armeabi-v7a")
                 for lib in ("local_smaps", "detectany_native")})
        dex = b"".join(apk.read(n) for n in apk.namelist() if n.endswith(".dex"))
        require(b"AuditActivity;" in dex and b"AuditRunnerTest;" in dex)
        require(not any(name in dex for name in (b"RiskAudit;", b"LocalL2Test;", b"CandidateTest;")))
    return hashlib.sha256(APK.read_bytes()).hexdigest()


def device():
    matches = [line.split()[0] for line in quiet("adb", "devices", "-l").decode().splitlines()
               if "model:" + MODEL in line.split() and line.split()[1] == "device"]
    require(len(matches) == 1)

    def adb(*args):
        return quiet("adb", "-s", matches[0], *args, timeout=90).decode().strip()

    def check():
        require(adb("get-devpath").startswith("usb:"))
        require(adb("shell", "getprop", "ro.product.model") == MODEL)

    check()
    return adb, check, matches[0]


def fingerprint(adb, package):
    value = adb("shell", "pm", "path", package)
    require(re.fullmatch(r"package:/data/app/[\w./=+~-]+/base\.apk", value))
    digest = adb("shell", "sha256sum", value[8:]).split()[0]
    require(re.fullmatch("[0-9a-f]{64}", digest))
    return digest


def installed(adb):
    return "package:" + PACKAGE in adb("shell", "pm", "list", "packages", PACKAGE).splitlines()


def baseline(adb):
    require(not installed(adb))
    originals = []
    for package, artifact in (("com.detectany.app", "debug/app-debug.apk"),
                              ("com.detectany.app.test", "androidTest/debug/app-debug-androidTest.apk")):
        digest = fingerprint(adb, package)
        require(digest == hashlib.sha256((Path("app/build/outputs/apk") / artifact).read_bytes()).hexdigest())
        originals.append(digest)
    return originals, sorted(adb("reverse", "--list").splitlines())


@contextmanager
def mapping(adb, port):
    name = f"tcp:{port}"
    def present():
        return any(line.split()[-2:] == [name, name] for line in adb("reverse", "--list").splitlines())
    adb("reverse", "--no-rebind", name, name)
    try:
        require(present())
        yield present
    finally:
        if present():
            adb("reverse", "--remove", name)
        require(not present())


def take(connection, size):
    buf = bytearray()
    while len(buf) < size:
        more = connection.recv(size - len(buf))
        require(more)
        buf.extend(more)
    return bytes(buf)


def launch(group, adb, serial, server, port, preflight, keys, terminal, reserve, finished):
    runner = group == "runner"
    nonce = secrets.token_hex(16)
    args = []
    for key, value in (("control", server.getsockname()[1]), ("port", port), ("nonce", nonce)):
        args += ["-e" if runner else "--es", key, str(value)]
    adb("shell", "am", "force-stop", PACKAGE)
    require(not adb("shell", "pidof " + PACKAGE + " || true"))
    command = (["instrument", "-w", *args, "-e", "class", "com.detectany.online.AuditRunnerTest",
                PACKAGE + "/androidx.test.runner.AndroidJUnitRunner"] if runner else
               ["start", "-W", *args, "-n", PACKAGE + "/com.detectany.online.AuditActivity"])
    with subprocess.Popen(["adb", "-s", serial, "shell", "am", *command],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            with server.accept()[0] as channel:
                channel.settimeout(18)
                require(secrets.compare_digest(take(channel, 32), nonce.encode()))
                require(take(channel, 1) == (b"\x01" if runner else b"\x02"))
                for i, mode in enumerate(MODES):
                    require(take(channel, 1) == bytes([10+i]))
                    preflight()
                    index = reserve() - 1
                    require(index == len(terminal))
                    channel.sendall(keys[index])
                    status = take(channel, 1)[0]
                    require(status <= 2)
                    terminal.append((group, mode, ("ok", "timeout", "failed")[status]))
                    finished()
                require(take(channel, 1) == b"\x14")
            output, _ = process.communicate(timeout=20)
            require(process.returncode == 0)
            require(output.count(b"OK (1 test)") == 1 if runner else b"Status: ok" in output)
        finally:
            if process.poll() is None:
                process.kill()
            adb("shell", "am", "force-stop", PACKAGE)

def aggregate(terminal, lines, permit):
    require(len(terminal) == len(lines) == 6)
    require([(group, mode) for group, mode, _ in terminal] ==
            [(group, mode) for group in GROUPS for mode in MODES])
    groups = {}
    coverage = {}
    for (group, mode, status), line in zip(terminal, lines):
        name = group + "/" + mode
        counts = groups.setdefault(name, Group())
        if line == "-":
            counts.add(Reply(status), permit)
            continue
        require(re.fullmatch(r"[0-3][01][0-4]{12}(?: [0-9]{3},[0-9]{1,3},[ABC][01]{6})*", line))
        header, *parts = line.split()
        coverage.setdefault(name, Counter())[header[2:]] += 1
        rows = []
        for part in parts:
            code, source, role = part.split(",")
            rows.append(dict(code=int(code), source=int(source), grade=role[0],
                             roles=tuple(c == "1" for c in role[1:])))
        counts.add(Reply(status, OUTCOMES[int(header[0])], header[1] == "1", tuple(rows)), permit)
    return {name: dict(g.summary(), coverage=dict(coverage.get(name, {}))) for name, g in groups.items()}


def run(mode):
    require(mode in ("--check", "--m5-redmi-six"))
    active = mode == "--m5-redmi-six"
    if active:
        require(time.time() < EXPIRY and RECORD.is_dir() and not (RECORD / BATCH.hex).exists())
    print("Checking isolated host", flush=True)
    keys = [secrets.token_hex(32).encode() for _ in range(6)]
    require(len(set(keys)) == 6)
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        prepare(tmp)
        adb, check, serial = device()
        previous = baseline(adb)
        binding = profile(MODEL, int(adb("shell", "getprop", "ro.build.version.sdk")))
        print("USB and original APKs verified", flush=True)
        with listener(tmp, keys, binding) as (host, port):
            digest = build(tmp)
            print("Isolated APK verified", flush=True)
            if not active:
                require(report(host) == ["-"] * 6)
                return
            with socket.socket() as control:
                control.bind(("127.0.0.1", 0))
                control.listen(1)
                control.settimeout(30)
                scope = Scope(purpose=TIER, destination=f"usb:https://127.0.0.1:{port}")
                permit = Permit(BATCH, scope, EXPIRY, 6, FIELDS, FIELDS)
                check()
                require(time.time() < permit.expires and baseline(adb) == previous)
                print("Installing temporary APK", flush=True)
                try:
                    try:
                        require("Success" in adb("install", "-t", str(APK)))
                    except subprocess.CalledProcessError as error:
                        if b"INSTALL_FAILED_USER_RESTRICTED" in error.stdout + error.stderr:
                            print("USB installation restricted", flush=True)
                        raise
                    require(fingerprint(adb, PACKAGE) == digest)
                    with ExitStack() as stack:
                        mapped = stack.enter_context(mapping(adb, port))
                        controlled = stack.enter_context(mapping(adb, control.getsockname()[1]))

                        def preflight():
                            check()
                            require(mapped() and controlled() and host.poll() is None)
                            require(permit.batch == BATCH and permit.scope == scope
                                    and permit.view == permit.retain == FIELDS and permit.limit == 6
                                    and time.time() < permit.expires)

                        terminal = []
                        preflight()
                        with ledger(RECORD, permit.batch) as (reserve, finished):
                            for group in GROUPS:
                                print("Launching", group, flush=True)
                                require(fingerprint(adb, PACKAGE) == digest)
                                launch(group, adb, serial, control, port, preflight, keys, terminal,
                                       reserve, finished)
                                print("Completed", group, flush=True)
                            summary = aggregate(terminal, report(host), permit)
                            with (RECORD / "m5-counts.json").open("x") as file:
                                json.dump(dict(harness=digest, groups=summary), file, sort_keys=True)
                                file.write("\n")
                finally:
                    if installed(adb) and fingerprint(adb, PACKAGE) == digest:
                        adb("uninstall", PACKAGE)
                    require(baseline(adb) == previous)
                    print("Original APKs and USB mappings restored", flush=True)
                print("M5 summary verified", flush=True)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        run(sys.argv[1])
    except (Exception, KeyboardInterrupt) as failure:
        import traceback
        print("Stopped", type(failure).__name__,
              [f.lineno for f in traceback.extract_tb(failure.__traceback__) if f.filename == __file__])
        sys.exit(1)
