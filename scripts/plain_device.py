"""Explicitly authorized device adapter. No command-line entry point or device auto-selection."""
from contextlib import contextmanager
from dataclasses import dataclass
import re
import secrets
import struct

from plain_host import APK, PACKAGE, pair, quiet, take
from plain_preflight import check, digest

MODELS = {"pixel": "Pixel 8", "redmi": "23124RN87C"}


@dataclass(frozen=True)
class Terminal:
    status: str
    times: tuple = ()
    resolved: tuple = ()
    projection: bytes = b""


class Peer:
    def __init__(self, pipe, identity, first, matches, shark):
        self.pipe = pipe
        self.identity = identity
        self.first = first
        self.verified = matches
        self.shark = shark

    def matches(self, slot, scope):
        return (self.first.device == slot.device and self.first.process == slot.process
                and self.verified(scope))

    def ready(self, slot):
        check(take(self.pipe, 1) == bytes([slot.index]))

    def attempt(self, slot, guard):
        # A separate token is issued only once collection has finished.
        self.pipe.sendall(bytes([49]))
        status = take(self.pipe, 1)[0]
        if status != 50:
            check(status in (1, 2))
            return Terminal("timeout" if status == 1 else "failed"), None
        guard()
        key = secrets.token_hex(32).encode()
        self.shark.arm(slot, key)
        guard()
        self.pipe.sendall(key)
        status = take(self.pipe, 1)[0]
        check(status in (0, 1, 2))
        if status == 0:
            times = struct.unpack(">6Q", take(self.pipe, 48))
            terminal = Terminal("ok", times, tuple(take(self.pipe, 12)), take(self.pipe, 32))
        else:
            terminal = Terminal("timeout" if status == 1 else "failed")
        return terminal, self.shark.result()

    def completed(self):
        check(take(self.pipe, 1) == bytes([20]))
        self.pipe.sendall(bytes([21]))


class Phone:
    def __init__(self, serial, device, scope):
        check(device in MODELS and serial)
        self.serial = serial
        self.device = device
        self.scope = scope

    def adb(self, *args):
        return quiet("adb", "-s", self.serial, *args, timeout=90)

    def verify(self):
        check(self.adb("get-devpath").startswith(b"usb:"))
        check(self.adb("shell", "getprop", "ro.product.model").decode().strip() == MODELS[self.device])

    def installed(self):
        return ("package:" + PACKAGE).encode() in self.adb("shell", "pm", "list", "packages", PACKAGE).splitlines()

    def fingerprint(self, package):
        path = self.adb("shell", "pm", "path", package).decode().strip()
        check(re.fullmatch(r"package:/data/app/[\w./=+~-]+/base\.apk", path))
        result = self.adb("shell", "sha256sum", path[8:]).split()[0].decode()
        check(re.fullmatch("[0-9a-f]{64}", result))
        return result

    def mappings(self):
        rows = []
        for line in self.adb("reverse", "--list").decode().splitlines():
            fields = line.split()
            if not fields:
                continue
            check(len(fields) in (2, 3) and all(":" in name for name in fields[-2:]))
            rows.append(tuple(fields[-2:]))
        return sorted(rows)

    def baseline(self):
        self.verify()
        check(not self.installed())
        return (self.fingerprint("com.detectany.app"), self.fingerprint("com.detectany.app.test"), self.mappings())

    @contextmanager
    def map_port(self, port):
        name = "tcp:" + str(port)
        pair = (name, name)
        check(not any(a == name for a, _ in self.mappings()))
        self.adb("reverse", "--no-rebind", name, name)
        try:
            check(pair in self.mappings())
            yield
        finally:
            if pair in self.mappings():
                self.adb("reverse", "--remove", name)
            check(pair not in self.mappings())

    def stop(self):
        check(self.fingerprint(PACKAGE) == self.scope.apk)
        self.adb("shell", "am", "force-stop", PACKAGE)
        check(not self.adb("shell", "pidof " + PACKAGE + " || true").strip())

    @contextmanager
    def installed_batch(self, original):
        check(original == self.baseline() and digest(APK) == self.scope.apk)
        try:
            check(b"Success" in self.adb("install", str(APK)))
            check(self.fingerprint(PACKAGE) == self.scope.apk)
            yield
        finally:
            self.verify()
            if self.installed() and self.fingerprint(PACKAGE) == self.scope.apk:
                self.adb("uninstall", PACKAGE)
            check(self.baseline() == original)

    @contextmanager
    def connected(self):
        self.verify()
        check(self.fingerprint(PACKAGE) == self.scope.apk)
        with self.map_port(self.scope.control), self.map_port(self.scope.port):
            yield

    @contextmanager
    def launch(self, first, channel, shark):
        self.verify()
        check(first.device == self.device and first.index == 0)
        self.stop()
        try:
            output = self.adb("shell", "am", "start", "-W", "-n", PACKAGE + "/com.detectany.online.PlainActivity",
                              "--ei", "control", str(self.scope.control))
            check(b"Status: ok" in output and b"Warning:" not in output)
            pid = self.adb("shell", "pidof", PACKAGE).strip()
            check(pid.isdigit())
            # This one-use Binder read is restricted to the shell UID and never logged.
            proof = self.adb("exec-out", "content", "read", "--uri", "content://com.detectany.plain.pairing/proof")

            def matches(scope):
                self.verify()
                mapped = self.mappings()
                return (self.scope == scope and self.adb("shell", "pidof", PACKAGE).strip() == pid
                        and all((f"tcp:{p}", f"tcp:{p}") in mapped for p in (scope.control, scope.port)))

            with pair(channel, proof, first, self.scope) as pipe:
                yield Peer(pipe, proof, first, matches, shark)
        finally:
            self.stop()
