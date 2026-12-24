"""Run real breakpoints against the signed, isolated screen-share test APK.

The runner never installs packages, changes system settings or accepts a PID.
Set ANDROID_SERIAL for the authorized device. All identifiers stay in memory.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import pathlib
import queue
import re
import secrets
import subprocess
import sys
import threading
import time

_SCRIPTS = pathlib.Path(__file__).resolve().parent
_APK = (_SCRIPTS.parent / "collectors/screen-share/build/outputs/apk" /
        "androidTest/debug/screen-share-debug-androidTest.apk")
_PACKAGE = "com.detectany.collectors.screenshare.test"
_TEST = "com.detectany.collectors.screenshare.DebuggerWindowTest"
_RUNNER = _PACKAGE + "/androidx.test.runner.AndroidJUnitRunner"
_STATUS = "INSTRUMENTATION_STATUS: debugWindow="
_ROW = re.compile(
    r"(baseline|first|second|detached) (\d{2,3}) (arm64-v8a|armeabi-v7a) "
    r"(worker|main) (\d+) (OK|DEGRADED|BLOCKED) (true|false|unknown) "
    r"(true|false|unknown) (present|absent|unknown) ([01]) (\d+) (\d+) (\d+)"
)


class WindowError(Exception):
    """A diagnostic safe to display without raw debugger or device output."""


def _require(ok: object, reason: str) -> None:
    if not ok:
        raise WindowError(reason)


def _adb(*args: str) -> str:
    result = subprocess.run(["adb", *args], text=True, capture_output=True,
                            check=False, timeout=10)
    _require(result.returncode == 0, "Device command failed: " + args[0])
    return result.stdout.strip()


def _verify_installation() -> None:
    _require(os.environ.get("ANDROID_SERIAL"), "Select one authorized device")
    name = _adb("shell", "pm", "path", _PACKAGE).removeprefix("package:")
    _require(re.fullmatch(r"/[a-zA-Z0-9_./=+~-]+/base\.apk", name),
             "Missing isolated test installation")
    digest = hashlib.sha256(_APK.read_bytes()).hexdigest()
    remote = _adb("shell", "sha256sum", name).partition(" ")[0]
    _require(digest == remote, "Test APK mismatch")
    _require(_idle(), "A test session is already running")
    print("Verified isolated APK", digest, flush=True)


def _idle() -> bool:
    # pidof exits with 1 when the selected package has no process.
    state = _adb("shell", "pidof " + _PACKAGE + " >/dev/null; echo $?")
    return state == "1"


def _pid() -> str:
    value = _adb("shell", "pidof", _PACKAGE)
    _require(re.fullmatch(r"[1-9][0-9]*", value), "Missing test process")
    return value


def _forward(stack: contextlib.ExitStack, destination: str) -> str:
    port = _adb("forward", "tcp:0", destination)
    _require(re.fullmatch(r"\d{1,5}", port), "No dedicated ADB forward")
    stack.callback(_adb, "forward", "--remove", "tcp:" + port)
    return port


class _Output:
    """Consume streamed tool output with a deadline, without persisting logs."""

    def __init__(self, process: subprocess.Popen):
        self._lines = queue.Queue()
        threading.Thread(target=self._read, args=(process.stdout,),
                         daemon=True).start()

    def _read(self, stream) -> None:
        for line in stream:
            self._lines.put(line.strip())
        self._lines.put(None)

    def next_line(self, prefix: str, timeout: float = 15) -> str:
        limit = time.monotonic() + timeout
        while True:
            try:
                line = self._lines.get(timeout=max(0, limit - time.monotonic()))
            except queue.Empty as exc:
                raise WindowError("Timed out waiting for " + prefix) from exc
            _require(line is not None, "Missing " + prefix)
            if line.startswith(prefix):
                return line[len(prefix):]


def _start(stack: contextlib.ExitStack, command: list[str]) -> subprocess.Popen:
    process = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True)
    stack.enter_context(process)
    stack.callback(_finish, process)
    return process


def _finish(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.stdin.close()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class _Managed:
    def __init__(self, stack: contextlib.ExitStack, pid: str):
        port = _forward(stack, "jdwp:" + pid)
        self._tool = _start(stack, [
            "java", "--add-modules", "jdk.jdi",
            str(_SCRIPTS / "ManagedBreakpoint.java"), port,
        ])
        self._output = _Output(self._tool)
        self._output.next_line("READY")

    def arm(self) -> None:
        self._tool.stdin.write("SAMPLE\n")
        self._tool.stdin.flush()

    def verify(self) -> None:
        line = self._output.next_line("HIT ")
        _require(re.fullmatch(r"-?\d+", line), "Invalid managed location")
        self._tool.stdin.write("CHECK\n")
        self._tool.stdin.flush()
        self._output.next_line("CONNECTED")
        print("C12 breakpoint on DebugEnvironmentProbe.read, line", line)

    def detach(self) -> None:
        self._tool.stdin.close()
        _require(self._tool.wait(timeout=5) == 0, "Managed detach failed")


def _install_debug_tool(stack: contextlib.ExitStack, executable: str,
                        arch: str) -> None:
    # The matching debugger from the local NDK lives only in this test APK's
    # private cache. It is never run as shell/root or copied to shared storage.
    toolchain = pathlib.Path(sys.executable).resolve().parents[2]
    source = (toolchain / "lib64/clang/14.0.7/lib/linux" / arch / "lldb-server")
    _require(source.is_file(), "Run with the project's NDK Python")
    stack.callback(_adb, "shell", "run-as", _PACKAGE, "rm", "-f", executable)
    with source.open("rb") as binary:
        result = subprocess.run([
            "adb", "shell", "-T", "run-as", _PACKAGE, "sh", "-c",
            "'cat > " + executable + "'",
        ], stdin=binary, capture_output=True, timeout=30, check=False)
    _require(result.returncode == 0, "Test debugger copy failed")
    digest = _adb("shell", "run-as", _PACKAGE, "sha256sum", executable)
    expected = hashlib.sha256(source.read_bytes()).hexdigest()
    _require(digest.partition(" ")[0] == expected,
             "Test debugger checksum mismatch")
    _adb("shell", "run-as", _PACKAGE, "chmod", "700", executable)


def _release_helper(server: subprocess.Popen, tool: str, address: str,
                    pid: str) -> None:
    # An interrupted ADB stream can leave the remote debugger waiting on its
    # socket. Only stop this run's private helper, never an unrelated session.
    if server.poll() is not None:
        return
    uid = _adb("shell", "run-as", _PACKAGE, "id", "-u")
    _require(re.fullmatch(r"[1-9][0-9]+", uid), "Invalid test UID")
    listing = _adb("shell", "run-as", _PACKAGE,
                   "ps", "-u", uid, "-o", "UID,PID,ARGS")
    expected = [tool.rsplit("/", 1)[1], "gdbserver", address, "--attach", pid]
    for line in listing.splitlines():
        fields = line.split()
        if (fields[2:] == expected and fields[0] == uid
                and re.fullmatch(r"[1-9][0-9]*", fields[1])):
            _adb("shell", "run-as", _PACKAGE, "kill", "-TERM", fields[1])
            server.wait(timeout=5)
            return


def _stop_unfinished(runner: subprocess.Popen) -> None:
    if runner.poll() is None:
        _adb("shell", "am", "force-stop", _PACKAGE)


class _Native:
    """Scope LLDB to a single test-only app and the ABI query in its own ELF."""

    def __init__(self, stack: contextlib.ExitStack, pid: str, abi: str,
                 token: str):
        try:
            import lldb  # Optional bindings shipped with the project's NDK.
        except ImportError as exc:
            raise WindowError("Run with the project's NDK Python") from exc

        self._api = lldb
        self._pid = int(pid)
        self._closed = False
        main64 = abi == "arm64-v8a"
        arch = "aarch64" if main64 else "arm"
        tool = "cache/lldb-" + token
        _install_debug_tool(stack, tool, arch)
        socket = "/da-window-" + token
        address = "unix-abstract://" + socket
        port = _forward(stack, "localabstract:" + socket)
        lldb.SBDebugger.Initialize()
        stack.callback(lldb.SBDebugger.Terminate)
        self._debugger = lldb.SBDebugger.Create(False)
        stack.callback(lldb.SBDebugger.Destroy, self._debugger)
        self._debugger.SetAsync(False)
        self._listener = self._debugger.GetListener()
        target = self._debugger.CreateTargetWithFileAndTargetTriple(
            None, arch + "-unknown-linux-android")
        _require(target.IsValid(), "Cannot create native test target")
        libs = (_SCRIPTS.parent / "core/native-platform/build/intermediates" /
                "library_jni/debug/copyDebugJniLibsProjectOnly/jni" / abi)
        _require((libs / "libdetectany_native.so").is_file(),
                 "Missing local native symbols")
        error = lldb.SBDebugger.SetInternalVariable(
            "target.exec-search-paths", str(libs),
            self._debugger.GetInstanceName())
        _require(error.Success(), "Cannot set native symbol path")
        _require(_pid() == pid, "Test process changed before native attach")
        self._server = _start(stack, [
            "adb", "shell", "-T", "run-as", _PACKAGE, tool, "gdbserver",
            address, "--attach", pid,
        ])
        stack.callback(_release_helper, self._server, tool, address, pid)
        time.sleep(0.4)
        _require(self._server.poll() is None, "Test LLDB unavailable")
        error = lldb.SBError()
        self._process = target.ConnectRemote(
            self._listener, "connect://127.0.0.1:" + port,
            "gdb-remote", error)
        if not error.Success() or not self._process.IsValid():
            message = (error.GetCString() or "").lower()
            kind = next((k for k in ("timeout", "timed out", "disconnect",
                                     "handshake", "failed to connect")
                         if k in message), "unclassified")
            raise WindowError("Native connection failed: " + kind)
        stack.callback(self.detach)
        _require(self._process.GetProcessID() == self._pid,
                 "Native target mismatch")
        if self._process.GetState() != lldb.eStateStopped:
            self._wait_state(lldb.eStateStopped)
        # Let ART receive SIGSEGV. A genuine unhandled signal must still
        # terminate the test and fail the run. A signal is never a breakpoint.
        signals = self._process.GetUnixSignals()
        fault = signals.GetSignalNumberFromName("SIGSEGV")
        _require(fault > 0 and signals.SetShouldSuppress(fault, False)
                 and signals.SetShouldStop(fault, False)
                 and not signals.GetShouldSuppress(fault),
                 "Cannot preserve runtime signal delivery")
        name = "Java_com_detectany_core_nativeplatform_ProbeJni_compiledAbi"
        self._point = target.BreakpointCreateByName(name)
        _require(self._point.GetNumResolvedLocations() == 1,
                 "Could not resolve the app ABI query")
        site = self._point.GetLocationAtIndex(0).GetAddress()
        module = site.GetModule().GetFileSpec().GetFilename()
        _require(module == "libdetectany_native.so", "Unexpected library")
        self._debugger.SetAsync(True)
        self._continue()

    def _continue(self) -> None:
        _require(self._process.Continue().Success(), "Native resume failed")
        self._wait_state(self._api.eStateRunning)

    def _wait_state(self, state: int) -> None:
        deadline = time.monotonic() + 5
        process = self._api.SBProcess
        event = self._api.SBEvent()
        while time.monotonic() < deadline:
            if not self._listener.WaitForEvent(1, event):
                continue
            if not process.EventIsProcessEvent(event):
                continue
            if not event.GetType() & process.eBroadcastBitStateChanged:
                continue
            current = process.GetStateFromEvent(event)
            if process.GetRestartedFromEvent(event):
                continue
            if current == state and self._process.GetState() == state:
                return
            if current in (self._api.eStateCrashed, self._api.eStateExited,
                           self._api.eStateDetached):
                raise WindowError("Native test session ended unexpectedly")
        actual = self._process.GetState()
        raise WindowError(f"Native state expected {state}, got {actual}")

    def verify(self, role: str) -> None:
        self._wait_state(self._api.eStateStopped)
        hits = [
            thread for thread in self._process
            if thread.GetStopReason() == self._api.eStopReasonBreakpoint
            and thread.GetStopReasonDataAtIndex(0) == self._point.GetID()
        ]
        if len(hits) != 1:
            reasons = sorted({
                (t.GetStopReason(),
                 t.GetStopReasonDataAtIndex(0)
                 if t.GetStopReason() == self._api.eStopReasonSignal else 0)
                for t in self._process if t.GetStopReason() > 1
            })
            raise WindowError(f"Unexpected native stop {reasons}, "
                              f"hits={self._point.GetHitCount()}")
        main = hits[0].GetThreadID() == self._pid
        self._continue()
        _require(main == (role == "main"), "Wrong breakpoint thread")
        print("Native breakpoint on ProbeJni.compiledAbi,", role)

    def check(self) -> None:
        _require(self._process.GetState() == self._api.eStateRunning,
                 "Lost native debugger during sample")

    def detach(self) -> None:
        if self._closed:
            return
        if self._process.GetState() == self._api.eStateRunning:
            _require(self._process.Stop().Success(), "Native stop failed")
            self._wait_state(self._api.eStateStopped)
        _require(self._process.Detach().Success(), "Native detach failed")
        self._closed = True
        self._server.wait(timeout=5)


def _window(output: _Output, phase: str, role: str) -> tuple[str, ...]:
    row = _ROW.fullmatch(output.next_line(_STATUS))
    _require(row and row[1] == phase and row[4] == role,
             "Unexpected window: " + phase)
    print(row[0], flush=True)
    return row.groups()


def _check(row: tuple[str, ...], managed: bool, native: bool) -> None:
    _require(row[5] != "BLOCKED" and row[6] == "true", "C12 unavailable")
    _require(row[7] == str(managed).lower(), "Managed observation mismatch")
    _require(row[8] == ("present" if native else "absent"),
             "Own trace observation mismatch")
    _require(int(row[9]) == int(native), "R204 evidence mismatch")
    evidence, score, total = map(int, row[9:12])
    _require(total >= evidence and score <= 100, "Invalid report totals")
    if total == evidence:
        _require(score == (6 if native else 0), "Isolated score mismatch")


def _run(stack: contextlib.ExitStack, mode: str, role: str) -> None:
    token = secrets.token_hex(12)
    runner = _start(stack, [
        "adb", "shell", "am", "instrument", "-w", "-r",
        "-e", "class", _TEST + "#isolatedWindows",
        "-e", "windowToken", token, "-e", "windowThread", role, _RUNNER,
    ])
    stack.callback(_stop_unfinished, runner)
    output = _Output(runner)
    baseline = _window(output, "baseline", role)
    _check(baseline, False, False)
    pid = _pid()
    managed = _Managed(stack, pid) if mode != "native" else None
    native = None
    if mode != "managed":
        native = _Native(stack, pid, baseline[2], token)
    ready = time.monotonic()
    for phase in ("first", "second", "detached"):
        last = phase == "detached"
        if managed and (last or phase == "second" and mode == "keep-native"):
            managed.detach()
            managed = None
        if native and (last or phase == "second" and mode == "keep-managed"):
            native.detach()
            native = None
        if phase != "first":
            time.sleep(0.5)
        _require(_pid() == pid, "Test process changed")
        if managed:
            managed.arm()
        _adb("shell", "run-as", _PACKAGE, "touch",
             "cache/window-" + token + "-" + phase)
        if native:
            native.verify(role)
        row = _window(output, phase, role)
        if managed:
            managed.verify()
        if native:
            native.check()
        _require(row[1:5] == baseline[1:5], "Runtime context changed")
        _check(row, bool(managed), bool(native))
        print("Verified", phase, "at", round((time.monotonic() - ready) * 1000),
              "ms after debugger readiness", flush=True)
    output.next_line("OK (1 test)")
    _require(runner.wait(timeout=5) == 0, "Device test failed")
    for _ in range(10):
        if _idle():
            return
        time.sleep(0.2)
    raise WindowError("Test process did not exit")


def main(args: list[str]) -> int:
    """Run one isolated session and clean up its handles."""
    try:
        modes = ("managed", "native", "keep-native", "keep-managed")
        _require(len(args) == 2 and args[0] in modes
                 and args[1] in ("main", "worker"), "Expected mode and role")
        _verify_installation()
        with contextlib.ExitStack() as stack:
            _run(stack, *args)
    except WindowError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError) as exc:
        print("Local tool unavailable:", type(exc).__name__, file=sys.stderr)
        return 2
    print("Isolated window passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
