"""Verify the Android library and three APKs in the opt-in build."""
import io
import os
from pathlib import Path
import struct
import subprocess
import zipfile
import sys


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def alignment(data):
    require(data[:4] == b"\x7fELF" and data[5] == 1, "Expected little-endian ELF")
    wide = data[4] == 2
    offset = struct.unpack_from("<Q" if wide else "<I", data, 32 if wide else 28)[0]
    step, count = struct.unpack_from("<HH", data, 54 if wide else 42)
    loads = 0
    for index in range(count):
        pos = offset + index * step
        if struct.unpack_from("<I", data, pos)[0] == 1:
            loads += 1
            size = struct.unpack_from("<Q" if wide else "<I", data, pos + (48 if wide else 28))[0]
            require(size >= 16384, "Unaligned load segment")
    require(loads, "No load segments")


sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
tools = max((p for p in (sdk / "build-tools").iterdir() if p.name[0].isdigit()),
            key=lambda p: int(p.name.split(".")[0]))
if sys.argv[1:] == ["--online"]:
    import c5_artifacts
    import re
    versions = re.findall(r'"com.detectany:online-sdk:([\w.-]+)"',
                          Path("tools/online-host/build.gradle.kts").read_text())
    require(len(versions) == 1, "Missing or ambiguous online host version")
    version = versions[0]
    for module in ("online-sdk", "native-platform"):
        root = Path("build/online-repository/com/detectany") / module / version
        with zipfile.ZipFile(root / f"{module}-{version}.aar") as aar:
            c5_artifacts.public(aar, aar=True)
    path = Path("tools/online-host/build/outputs/apk/release/online-host-release-unsigned.apk")
    subprocess.run([tools / "zipalign", "-c", "-P", "16", "4", path], check=True)
    permissions = subprocess.check_output([tools / "aapt", "dump", "permissions", path], text=True)
    require([line.split("'")[1] for line in permissions.splitlines() if line.startswith("uses-permission")]
            == ["android.permission.INTERNET"], "Unexpected online permission")
    c5_artifacts.manifest(subprocess.check_output(
        [tools / "aapt", "dump", "xmltree", path, "AndroidManifest.xml"], text=True), compiled=True)
    with zipfile.ZipFile(path) as apk:
        c5_artifacts.public(apk)
        libraries = {name for name in apk.namelist() if name.endswith(".so")}
        require(libraries == {f"lib/{abi}/libdetectany_native.so" for abi in ("arm64-v8a", "armeabi-v7a")},
                "Unexpected online native dependency")
        for name in libraries:
            data = apk.read(name)
            alignment(data)
            require(b"ObservedProperty_read" in data and b"ObservedProperty_fixture" not in data
                    and b"ObservedProperty_encodePaths" not in data, "Incorrect release JNI surface")
        dex = b"".join(apk.read(n) for n in apk.namelist() if n.endswith(".dex"))
        require(b"OnlineSdk;" in dex and b"v2/collections" in dex and b"v1/collections" not in dex,
                "Unexpected online entry point")
        for marker in (b"collectLocal", b"QuickCollectorSdk", b"FullCollectorSdk", b"SharkTransport",
                       b"QuickStrategy", b"ScanReport", b"DetectionEngine", b"v1/evaluations", b"v1/sessions"):
            require(marker not in dex, "Unexpected offline or session entry point")
    print("Online release permissions, JNI, alignment and entry point verified")
    sys.exit(0)

consumer = None
if len(sys.argv) == 3 and sys.argv[1] == "--consumer":
    consumer = Path(sys.argv[2])
elif sys.argv[1:] not in ([], ["--off"], ["--app-sdk"]):
    raise SystemExit("Usage: check_pilot_apks.py [--off | --online | --app-sdk | --consumer STAGED_ROOT]")
pure = (consumer or Path(".")) / "pilot-collector/build/outputs/apk/debug/pilot-collector-debug.apk"
app = Path("app/build/outputs/apk/debug/app-debug.apk")
test = Path("app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk")
host_only = (b"Lcom/detectany/schema/", b"Lcom/detectany/session/", b"Lcom/detectany/evaluation/",
             b"Lcom/detectany/http/", b"Lcom/detectany/transport/")
route = b"Lcom/detectany/app/OfflineCollection;"
route_test = b"Lcom/detectany/app/AppSdkRouteTest;"
sdk_timer = b"Lcom/detectany/app/SdkTiming;"
stage_timer = b"Lcom/detectany/app/QuickStages;"
cpu_timer = b"Lcom/detectany/collector/QuickCpu;"
if sys.argv[1:] == ["--app-sdk"]:
    permissions = subprocess.check_output([tools / "aapt", "dump", "permissions", app], text=True)
    expected = {"android.permission.DETECT_SCREEN_RECORDING", "android.permission.INTERNET",
                "android.permission.ACCESS_NETWORK_STATE", "com.detectany.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"}
    require({line.split("'")[1] for line in permissions.splitlines() if line.startswith("uses-permission")}
            == expected, "Unexpected app permissions")
    for path in (app, test):
        with zipfile.ZipFile(path) as apk:
            data = b"".join(apk.read(n) for n in apk.namelist() if n.endswith(".dex"))
            for marker in host_only + (b"Lcom/detectany/engine/", b"Lcom/detectany/demo/",
                                       b"Lcom/detectany/fixture/", b"PilotFullSdkDeviceTest"):
                require(marker not in data, "Service or comparison code in SDK app build")
            require("assets/risk-apps.json" not in apk.namelist(), "Private list in SDK app build")
            require((route_test in data) == (path == test), "Wrong route test configuration")
            require((sdk_timer in data) == (path == test) and stage_timer not in data, "Wrong SDK timing host")
            require(cpu_timer not in data and (b"sdkCpuUs" in data) == (path == test), "Wrong SDK CPU host")
            # The foreground test calls the installed SDK. References are expected, definitions are not.
            if path == test:
                descriptors = subprocess.check_output([tools / "dexdump", path])
                classes = {line.split(b"'")[1] for line in descriptors.splitlines()
                           if line.strip().startswith(b"Class descriptor") and b"'" in line}
                require(b"Lcom/detectany/app/AppSdkCoverageTest;" in classes, "Missing foreground coverage test")
                require(b"Lcom/detectany/app/SdkTimingDeviceTest;" in classes, "Missing SDK timing test")
                require(not any(c.startswith((b"Lcom/detectany/sdk/", b"Lcom/detectany/collector/"))
                                for c in classes), "SDK implementation duplicated in instrumentation APK")
                require(b"Lcom/detectany/sdk/FullCollectorSdk;" in data, "Missing SDK coverage reference")
                require(b"Lcom/detectany/sdk/QuickCollectorSdk;" in data, "Missing quick SDK timing reference")
            # The device test references both plans to verify the block counts.
            for plan in (b"AndroidQuickV1", b"AndroidFullV1"):
                require(b"Lcom/detectany/protocol/" + plan + b";" in data, f"Missing plan in {path.name}")
            for marker in (route, b"Lcom/detectany/sdk/QuickCollectorSdk;", b"Lcom/detectany/sdk/FullCollectorSdk;",
                           b"Lcom/detectany/sdk/internal/DeviceCollector;",
                           b"Lcom/detectany/sdk/AndroidFullReaders;", b"Lcom/detectany/collector/FullRequest;"):
                if path == test and marker in (b"Lcom/detectany/sdk/FullCollectorSdk;",
                                               b"Lcom/detectany/sdk/QuickCollectorSdk;"):
                    continue  # Verified as a reference only above.
                require((marker in data) == (path == app), f"Wrong SDK dependency in {path.name}: {marker!r}")
            if path == app:
                require(apk.getinfo("assets/guard-v1.bin").file_size == 36, "Missing host baseline")
        print(path.name, path.stat().st_size, "bytes SDK route OK")
    raise SystemExit(0)

if sys.argv[1:] == ["--off"]:
    for path in (app, test):
        with zipfile.ZipFile(path) as apk:
            for name in apk.namelist():
                if name.endswith((".dex", ".so")):
                    data = apk.read(name)
                    for marker in host_only + (route, route_test, sdk_timer, stage_timer, cpu_timer, b"sdkCpuUs",
                                               b"ObservedProperty", b"ObservedSmaps", b"Lcom/detectany/engine/",
                                               b"Lcom/detectany/collector/", b"Lcom/detectany/protocol/",
                                               b"Lcom/detectany/sdk/", b"PilotQuickDeviceTest"):
                        require(marker not in data, f"Pilot code left in {path.name}: {marker!r}")
        print(path.name, path.stat().st_size, "bytes pilot disabled")
    raise SystemExit(0)

if consumer:
    from pilot_distribution import artifact
    aar_path = consumer / "android-debug" / artifact("collector-sdk")
else:
    aar_path = Path("collector-sdk/build/outputs/aar/collector-sdk-debug.aar")
with zipfile.ZipFile(aar_path) as aar:
    require(b"uses-permission" not in aar.read("AndroidManifest.xml"), "Unexpected SDK permission")
    require(not any(n.startswith(("assets/", "libs/", "jni/")) for n in aar.namelist()), "Unexpected SDK payload")
    with zipfile.ZipFile(io.BytesIO(aar.read("classes.jar"))) as jar:
        for name in ("QuickCollectorSdk", "FullCollectorSdk", "LocalCollection", "AndroidFullReaders", "MountMemoryTargets",
                     "internal/MountReader", "internal/MemoryReader", "BehaviorTargets",
                     "internal/CodeReader", "internal/BehaviorReader", "LocalAppTargets", "InstrumentTargets",
                     "internal/AppReader", "internal/InstrumentReader", "VirtualTargets",
                     "LocalServiceTargets", "internal/VirtualReader", "internal/PostureReader",
                     "ScreenSession", "internal/ScreenReader", "internal/GuardReader"):
            require(f"com/detectany/sdk/{name}.class" in jar.namelist(), "Missing SDK entry point")
        for name in jar.namelist():
            if name.endswith(".class"):
                require(name.startswith("com/detectany/sdk/"), "Unexpected class in SDK")
                code = jar.read(name)
                forbidden = (b"engine/", b"data/", b"feature/", b"session/", b"evaluation/", b"http/", b"transport/", b"core/rules/",
                             b"core/engine/", b"core/model/", b"collectors/", b"app/", b"selfguard/")
                require(all(b"com/detectany/" + suffix not in code for suffix in forbidden),
                        "Unexpected SDK dependency")
    print(aar_path.name, aar_path.stat().st_size, "bytes OK")

subprocess.run([tools / "zipalign", "-c", "-P", "16", "4", pure], check=True)
permissions = subprocess.check_output([tools / "aapt", "dump", "permissions", pure], text=True)
require("uses-permission" not in permissions, "Unexpected permission in collector")
if consumer:
    test_apk = consumer / "pilot-collector/build/outputs/apk/androidTest/debug/pilot-collector-debug-androidTest.apk"
    paths = (pure, test_apk)
else:
    paths = (pure, app, test)
for path in paths:
    with zipfile.ZipFile(path) as apk:
        data = b"".join(apk.read(n) for n in apk.namelist() if n.endswith(".dex"))
        require(all(marker not in data for marker in host_only + (route, route_test, b"Lcom/detectany/demo/", b"Lcom/detectany/fixture/")),
                "Host or synthetic fixture in APK")
        require((stage_timer in data) == (path == test) and sdk_timer not in data, "Wrong diagnostic host")
        require((cpu_timer in data) == (path == test) and b"sdkCpuUs" not in data, "Wrong CPU diagnostic host")
        for marker in (b"Lcom/detectany/app/LocalAppCoverageTest;", b"Lcom/detectany/app/C5Baseline;"):
            require((marker in data) == (path == test), "Wrong C5 verification host")
        if path == app:
            require(b"Lcom/detectany/sdk/" not in data, "SDK in white-box main APK")
        for marker in (b"Lcom/detectany/engine/QuickStrategy;", b"Lcom/detectany/engine/SummaryFormatter;",
                       b"Lcom/detectany/engine/MountStrategy;", b"Lcom/detectany/engine/MountAdmission;",
                       b"Lcom/detectany/engine/MountLayoutRules;", b"Lcom/detectany/engine/EndpointStrategy;",
                       b"Lcom/detectany/engine/EndpointAdmission;", b"Lcom/detectany/engine/AppAdmission;",
                       b"Lcom/detectany/engine/AppStrategy;", b"Lcom/detectany/engine/MemoryAdmission;",
                       b"Lcom/detectany/engine/MemoryStrategy;", b"Lcom/detectany/engine/RuntimeStrategy;",
                       b"Lcom/detectany/engine/RuntimeAdmission;", b"Lcom/detectany/engine/PlatformAdmission;",
                       b"Lcom/detectany/engine/PlatformStrategy;", b"Lcom/detectany/engine/FullStrategy;",
                       b"Lcom/detectany/engine/FullAdmission;",
                       b"Lcom/detectany/engine/FullBatch;",
                       b"Lcom/detectany/engine/FullIngress;"):
            require((marker in data) == (path == test), "Wrong evaluation dependency")
        if path in (pure, app):
            require(apk.namelist().count("assets/guard-v1.bin") == 1 and
                    apk.getinfo("assets/guard-v1.bin").file_size == 36, "Missing or invalid host baseline")
        if path == pure:
            for marker in (b"Lcom/detectany/data/signature/", b"Lcom/detectany/feature/report/",
                           b"Lcom/detectany/core/rules/", b"Lcom/detectany/engine/",
                           b"Lcom/detectany/core/engine/", b"Lcom/detectany/core/model/",
                           b"Lcom/detectany/collectors/", b"Lcom/detectany/app/", b"Lcom/detectany/selfguard/",
                           b"Lcom/detectany/fixtures/", b"u:r:detectany_nonexistent_control:s0",
                           b"u:r:ksu_file:s0", b"u:r:lsposed:s0", b"gum-js-loop", b"frida-agent",
                           b"pool-frida", b"Lcom/detectany/collectors/instrumentprobe/",
                           b"/data/bluestacks.prop", b"/dev/vboxguest", b"tencent_gameloop", b"scrcpy",
                           b"screenshare.remote_desktop", b"overlay.touch_obscured", b"selfguard.repackaged_signature",
                           b"selfguard.dex_crc", b"selfguard.tracer_pid", b"SilentResponsePolicy"):
                require(marker not in data, "Unexpected database, report or strategy")
            for marker in (b"Lcom/detectany/sdk/QuickCollectorSdk;", b"Lcom/detectany/sdk/internal/DeviceCollector;",
                           b"Lcom/detectany/pilot/collector/QuickScan;", b"Lcom/detectany/sdk/FullCollectorSdk;",
                           b"Lcom/detectany/sdk/internal/MountReader;", b"Lcom/detectany/sdk/internal/MemoryReader;",
                           b"Lcom/detectany/sdk/internal/CodeReader;", b"Lcom/detectany/sdk/internal/BehaviorReader;",
                           b"Lcom/detectany/sdk/internal/AppReader;", b"Lcom/detectany/sdk/internal/InstrumentReader;",
                           b"Lcom/detectany/sdk/internal/VirtualReader;", b"Lcom/detectany/sdk/internal/PostureReader;",
                           b"Lcom/detectany/sdk/internal/ScreenReader;", b"Lcom/detectany/sdk/ScreenSession;",
                           b"Lcom/detectany/sdk/internal/GuardReader;", b"Lcom/detectany/core/nativeplatform/GuardJni;",
                           b"Lcom/detectany/sdk/BehaviorTargets;", b"Lcom/detectany/sdk/AndroidFullReaders;", b"Lcom/detectany/pilot/collector/FullScan;"):
                require(marker in data, "Missing collector or Java sample")
            require(not any(n.endswith(("bundled.json", "risk-apps.json")) for n in apk.namelist()), "List in APK")
            abis = set()
            for name in apk.namelist():
                if name.endswith(".so"):
                    abis.add(name.split("/")[1])
                    library = apk.read(name)
                    if name.endswith("/libdetectany_native.so"):
                        for operation in (b"decodeBaseline", b"constantTimeEquals"):
                            require(b"Java_com_detectany_core_nativeplatform_GuardJni_" + operation in library,
                                    "Missing native guard bridge")
                        require(b"Java_com_detectany_selfguard_" not in library, "Legacy guard bridge")
                        require(b"ObservedSmaps_count" in library, "Missing pilot smaps reader")
                    alignment(library)
            require(abis == {"arm64-v8a", "armeabi-v7a"}, "Missing ABI")
        print(path.name, path.stat().st_size, "bytes OK")
