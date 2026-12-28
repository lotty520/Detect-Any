"""Isolated ordinary-Activity build and USB control. No adb is invoked by build/check."""
from collections import Counter
from contextlib import contextmanager
import hashlib
import hmac
import os
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

from plain_preflight import ROOT, DIGEST, check, digest, preflight

PACKAGE = "com.detectany.plain"
BASE = ROOT / "tools/online-host/plain"
APK = BASE / "build/outputs/apk/release/plain-release.apk"


def quiet(*args, timeout=60, env=None):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, env=env)
    if result.returncode and args[:2] == ("adb", "-s") and args[3:4] == ("install",):
        if b"INSTALL_FAILED_USER_RESTRICTED" in result.stdout + result.stderr:
            raise PermissionError("USB installation restricted")
        raise OSError("USB installation failed")
    check(result.returncode == 0)
    return result.stdout


def identity(tmp):
    """Create fresh, separate loopback identities in a private temporary directory."""
    config = tmp / "cert.cnf"
    config.write_text("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=cert\n"
                      "[dn]\nCN=127.0.0.1\n[cert]\nsubjectAltName=IP:127.0.0.1\n"
                      "extendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
    raw = tmp / "res/raw"
    raw.mkdir(parents=True)
    password = secrets.token_hex(18)
    for name in ("plain_control", "shark_loopback"):
        key = tmp / (name + ".key")
        pem = tmp / (name + ".pem")
        quiet("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
              "-config", config, "-keyout", key, "-out", pem)
        quiet("openssl", "x509", "-in", pem, "-outform", "DER", "-out", raw / (name + ".der"))
    quiet("openssl", "pkcs12", "-export", "-in", pem, "-inkey", key, "-out", tmp / "host.p12",
          "-passout", "env:PLAIN_PASSWORD", env=dict(os.environ, PLAIN_PASSWORD=password))
    return password


def inspect_apk(tmp):
    tools = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"]) / "build-tools"
    tools = max(tools.glob("[0-9]*/aapt"), key=lambda p: int(p.parent.name.split(".")[0])).parent
    quiet(tools / "zipalign", "-c", "-P", "16", "4", APK)
    quiet(tools / "apksigner", "verify", APK)
    info = quiet(tools / "aapt", "dump", "badging", APK).decode()
    check(info.startswith("package: name='" + PACKAGE + "'") and "application-debuggable" not in info)
    check([s.split("'")[1] for s in info.splitlines() if s.startswith("uses-permission")] ==
          ["android.permission.INTERNET"])
    manifest = quiet(tools / "aapt", "dump", "xmltree", APK, "AndroidManifest.xml")
    check(b"E: instrumentation" not in manifest and b"PlainActivity" in manifest
          and b"PairingProvider" in manifest and b"android:testOnly" not in manifest
          and manifest.count(b'="android.permission.DUMP"') == 2)
    with zipfile.ZipFile(APK) as apk:
        names = apk.namelist()
        check(len(set(names)) == len(names))
        check({n for n in names if n.endswith(".so")} ==
              {f"lib/{abi}/lib{lib}.so" for abi in ("arm64-v8a", "armeabi-v7a")
               for lib in ("local_smaps", "detectany_native")})
        for n in names:
            if n.endswith(".so"):
                lib = apk.read(n)
                wide = lib[4] == 2
                offset = struct.unpack_from("<Q" if wide else "<I", lib, 32 if wide else 28)[0]
                step, count = struct.unpack_from("<HH", lib, 54 if wide else 42)
                loads = [offset+i*step for i in range(count)
                         if struct.unpack_from("<I", lib, offset+i*step)[0] == 1]
                check(loads and all(struct.unpack_from("<Q" if wide else "<I", lib,
                      pos+(48 if wide else 28))[0] >= 16384 for pos in loads))
        check([n for n in names if n.startswith("assets/")] == ["assets/bundled.json"])
        check(hashlib.sha256(apk.read("assets/bundled.json")).hexdigest() == DIGEST)
        check(Counter(apk.read(n) for n in names if n.endswith(".der")) ==
              Counter(p.read_bytes() for p in (tmp / "res/raw").glob("*.der")))
        dex = b"".join(apk.read(n) for n in names if n.endswith(".dex"))
        check(b"PlainActivity;" in dex and b"PairingProvider;" in dex and all(
            m not in dex for m in (b"androidx/test/", b"org/junit/", b"AndroidJUnitRunner",
                                   b"RiskAudit;", b"LocalL2Test;", b"PRIVATE_MARKER")))
    return digest(APK)


def build(tmp):
    preflight()
    quiet("./gradlew", "--offline", "--quiet", "-p", "tools/online-host",
          "-PDA_PLAIN_TLS_RES=" + str(tmp / "res"), ":plain:plainDependencies",
          ":plain:assembleRelease", timeout=240)
    return inspect_apk(tmp)


def take(stream, size):
    data = bytearray()
    while len(data) < size:
        packet = stream.recv(size - len(data))
        if not packet:
            raise ConnectionError("Incomplete control exchange")
        data.extend(packet)
    return bytes(data)


@contextmanager
def control(tmp):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(tmp / "plain_control.pem", tmp / "plain_control.key")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(25)
        yield listener, tls


@contextmanager
def pair(channel, proof, first, scope):
    listener, tls = channel
    check(len(proof) == 32 and scope.control == listener.getsockname()[1])
    with listener.accept()[0] as raw:
        raw.settimeout(20)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with tls.wrap_socket(raw, server_side=True) as pipe:
            check(hmac.compare_digest(take(pipe, 32), proof))
            pipe.sendall(struct.pack(">I?", scope.port, first.busy))
            yield pipe


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        identity(tmp)
        print("Isolated APK verified", build(tmp))
