#!/usr/bin/env python3
"""Collect one opt-in foreground trace on macOS. Independent confirmation is offline."""
import argparse
import errno
import json
import os
import pty
import re
import secrets
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

from mirror_replay import MIRROR, validate, window

ROOT = Path(__file__).resolve().parents[1]
APP = "com.detectany.app"
REVIEW = APP + ".ScreenRecordingDeviceTest#mirrorTrace"
CONTROL = MIRROR - {"readonly"}


class Stop(Exception):
    """Only fixed reason codes may leave the process."""


def ms():
    return time.monotonic_ns() // 1_000_000


def query(*cmd, timeout=3):
    return sp.check_output(cmd, stderr=sp.DEVNULL, timeout=timeout, text=True).strip()


def select_device(explicit, devices):
    online = [r.split()[0] for r in devices.splitlines() if r.split()[1:] == ["device"]]
    if explicit:
        if explicit in online:
            return explicit
    elif len(online) == 1:
        return online[0]
    raise Stop("device")


def permissions(mode, page, mirror, control):
    if not page or (mode in MIRROR and not mirror) or (mode in CONTROL and not control):
        raise Stop("authorization")


def command(serial, mode):
    if mode not in MIRROR:
        raise Stop("mode")
    cmd = ["scrcpy", "-s", serial, "--display-id=0", "--no-audio", "--no-clipboard-autosync",
           "--no-power-on", "--max-size=960", "--time-limit=12", "--print-fps",
           "--window-title=Detect-Any test " + mode]
    if mode == "readonly":
        return cmd + ["--no-control"]
    if mode == "keyboard_sdk":
        return cmd + ["--keyboard=sdk", "--mouse=disabled", "--gamepad=disabled"]
    return cmd + ["--keyboard=disabled", "--gamepad=disabled",
                  "--mouse=" + ("sdk" if mode == "sdk" else "uhid")]


def stop_owned(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=2)
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2)


def sample(line, origin):
    fields = {}
    for item in line.split():
        key, value = item.split("=", 1)
        if key in fields:
            raise ValueError()
        if key in ("risks", "counts"):
            value = [int(n) for n in value.split(",")]
        elif key in ("t", "end"):
            value = int(value) - origin
        elif key in ("score", "n", "events", "downs", "keys") or (key == "displays" and value != "UNKNOWN"):
            value = int(value)
        fields[key] = value
    return fields


class Session:
    def __init__(self, serial, mode):
        self.adb = ["adb", "-s", serial]
        self.serial = serial
        self.mode = mode
        self.test = self.mirror = None
        self.passed = False
        self.failed = threading.Event()
        self.start = ms()
        self.samples = []
        self.ticks = []

    def shell(self, cmd):
        return query(*self.adb, "shell", cmd, timeout=1.5)

    def guard(self):
        output = self.shell("dumpsys window | grep -E 'mCurrentFocus=|mFocusedApp='")
        focus = [s for s in output.splitlines() if "mCurrentFocus=" in s and "=null" not in s]
        if len(focus) != 1 or not re.search(r'com\.detectany\.app/(?:com\.detectany\.app)?\.MainActivity[ }]', focus[0]):
            raise Stop("focus")

    def clear(self):
        # Compare only a boolean, never log or persist a process listing.
        return self.shell("ps -A -o ARGS | grep -c '[c]om.genymobile.scrcpy.Server' || true") == "0"

    def clock(self):
        # Device uptime is truncated to centiseconds. Use the shortest round trip.
        pairs = []
        for _ in range(3):
            a = ms()
            device = int(float(self.shell("cat /proc/uptime").split()[0]) * 1000)
            b = ms()
            pairs.append((a-device-11, b-device+1))
        return min(pairs, key=lambda p: p[1]-p[0])

    def bracket(self, origin):
        return [v + self.device_origin - self.start for v in origin]

    def trace(self):
        try:
            for line in self.test.stdout:
                if "INSTRUMENTATION_STATUS: mirror=" in line:
                    if len(self.samples) >= 48:
                        raise ValueError()
                    self.samples.append(sample(line.partition("mirror=")[2], self.device_origin))
                if line.strip() == "OK (1 test)":
                    self.passed = True
        except (ValueError, OSError):
            self.failed.set()

    def frames(self, master):
        try:
            with os.fdopen(master, "r", errors="replace") as stream:
                for line in stream:
                    match = re.search(r"(\d+(?:\.\d+)?) fps\b", line, re.I)
                    if match:
                        self.ticks.append([ms()-self.start, int(float(match[1]))])
                        if len(self.ticks) > 128:
                            self.failed.set()
                            return
        except OSError as e:
            if e.errno != errno.EIO:
                self.failed.set()

    def launch(self):
        master, slave = pty.openpty()
        try:
            self.mirror = sp.Popen(command(self.serial, self.mode), stdout=slave, stderr=slave)
        except OSError:
            os.close(master)
            raise
        finally:
            os.close(slave)
        self.reader = threading.Thread(target=self.frames, args=(master,), daemon=True)
        self.reader.start()

    def monitor(self, begin):
        while ms()-begin < 16000:
            if self.failed.is_set() or self.test.poll() is not None:
                raise Stop("failed")
            if self.mirror and self.mirror.poll() is not None:
                if self.mirror.returncode:
                    raise Stop("failed")
                self.reader.join(timeout=1)
                if self.reader.is_alive():
                    raise Stop("failed")
                return
            if not self.mirror and ms()-begin >= 12000:
                return
            self.guard()
            time.sleep(.18)
        raise Stop("timeout")

    def ensure_disconnected(self):
        for _ in range(8):
            if self.clear():
                return
            time.sleep(.25)
        raise Stop("cleanup")

    def phase(self):
        self.guard()
        begin = ms()
        try:
            if self.mode in MIRROR:
                self.launch()
            self.monitor(begin)
            stop = ms()
        finally:
            if self.mirror:
                stop_owned(self.mirror)
                self.ensure_disconnected()
        return begin-self.start, stop-self.start

    def digest(self, package):
        path = self.shell("pm path " + package)
        if not re.fullmatch(r"package:/[a-zA-Z0-9_.=/~+-]+/base.apk", path):
            raise Stop("build")
        return self.shell("sha256sum " + path[8:]).split()[0]

    def run(self):
        if not self.clear():
            raise Stop("existing")
        version = query("scrcpy", "--version").split()[1]
        s = dict(id=secrets.token_hex(8), mode=self.mode, status="complete", version=version,
                 model=self.shell("getprop ro.product.model"), api=int(self.shell("getprop ro.build.version.sdk")),
                 apk=self.digest(APP), tests=self.digest(APP+".test"))
        first = self.clock()
        self.start = ms()
        self.device_origin = self.start - (first[0]+first[1])//2
        args = [*self.adb, "shell", "am", "instrument", "-w", "-e", "recordingReview", "mirror",
                "-e", "staticPage", "1" if self.mode == "idle" else "0",
                "-e", "class", REVIEW, APP+".test/androidx.test.runner.AndroidJUnitRunner"]
        # The host never sends an expected result or session label to the app.
        self.test = sp.Popen(args, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True)
        worker = threading.Thread(target=self.trace, daemon=True)
        try:
            worker.start()
            while len(self.samples) < 7:
                if self.failed.is_set() or self.test.poll() is not None:
                    raise Stop("failed")
                if ms()-self.start > 15000:
                    raise Stop("timeout")
                time.sleep(.05)
            if len(self.samples) > 10 or self.samples[-1]["watch"] != "OK":
                raise Stop("failed")
            s["start"], s["stop"] = self.phase()
            self.test.wait(timeout=max(1, 50000-(ms()-self.start))/1000)
            worker.join(timeout=1)
            if self.failed.is_set() or not self.passed or len(self.samples) != 48 or self.test.returncode:
                raise Stop("failed")
            s.update(clocks=[self.bracket(first), self.bracket(self.clock())], fps=self.ticks, samples=self.samples)
            validate(s)
            return s
        finally:
            stop_owned(self.test)
            if not worker.is_alive():
                self.test.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial")
    parser.add_argument("--mode", choices=["idle", "dynamic", "local", *sorted(MIRROR)],
                        default="readonly")
    for flag in ("page", "mirror", "control"):
        parser.add_argument("--allow-"+flag, action="store_true")
    args = parser.parse_args()
    try:
        permissions(args.mode, args.allow_page, args.allow_mirror, args.allow_control)
        serial = select_device(args.serial, query("adb", "devices"))
        s = Session(serial, args.mode).run()
        folder = ROOT / "local" / "mirror"
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        dest = folder / (s["id"]+".json")
        with os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            json.dump(s, out)
        aligned = window(s)
        print(s["mode"], s["id"], "frames", len(s["fps"]), "overlap", len(aligned[1]) if aligned else 0,
              "downs", s["samples"][-1]["downs"], "keys", s["samples"][-1]["keys"],
              "awaiting independent confirmation")
        return 0 if aligned else 1
    except Stop as exc:
        print("Stopped:", exc, file=sys.stderr)
    except KeyboardInterrupt:
        print("Cancelled", file=sys.stderr)
    except (ValueError, OSError, TypeError, KeyError, IndexError, sp.SubprocessError):
        print("Unavailable or invalid experiment data", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
