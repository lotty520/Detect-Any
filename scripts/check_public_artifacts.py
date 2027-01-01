"""ON-NFR-003. Check public build inputs and outputs, including compressed dependencies."""
import argparse
import io
import os
from pathlib import Path
import re
import subprocess
from xml.etree import ElementTree as ET
import zipfile

from check_online_candidate import ROOT, require, verify, check_encoding

ABIS = {"arm64-v8a", "armeabi-v7a"}
APP = "app/build/outputs/apk"
APKS = {
    f"{APP}/debug/app-debug.apk": "app",
    f"{APP}/release/app-release-unsigned.apk": "app",
    "tools/online-host/build/outputs/apk/release/online-host-release-unsigned.apk": "host",
}
MARKERS = (
    "catalog.derbin", "roots.bin", "profile.bin",
    "QuickTable", "QuickProjection", "PropertyProjection", "AndroidFullReaders", "FullProjection",
    "AndroidQuickKt", "/v2/tickets", "/v2/collections", "/v3/collections", "DetectAny/L3/v2/",
    "LocalAppTargets", "AppFingerprintCollector", "AndroidLocalV3", "SyntheticProofSample",
    "risk-apps.json", "bundled.json", "deviceBaselines", "dexStrings", "certPins",
    "libshark_packages.so", "matchRuleIdPrefixes", "BundledSignatureDb", "ScoreModel",
    "com/detectany/core/engine/", "com/detectany/core/rules/", "com/detectany/data/signature/",
    "com/detectany/evaluation/", "com/detectany/protocol/apptrial/",
)
TOKENS = {s.encode(enc) for item in MARKERS for s in (item, item.replace("/", "."))
          for enc in ("utf8", "utf-16le")}
POLICY = re.compile(rb'"(?:ruleId|weight|confidence|valueContains|packageNames|automationPackages)"\s*:')
ARCHIVES = (".jar", ".aar", ".apk", ".zip")
MAX_ENTRY = 96 * 1024 * 1024


def scan(name, data, depth=0, budget=None):
    require(depth <= 6 and len(data) <= MAX_ENTRY, "Archive limit exceeded")
    if budget is None:
        budget = [512 * 1024 * 1024]
    budget[0] -= len(data)
    require(budget[0] >= 0, "Expanded archive limit exceeded")
    require(not any(token in name.encode() for token in TOKENS), f"Private or retired marker in {name}")
    require((depth == 0 and name == "online-sdk/observation-inputs.json") or
            name.split("/")[-1] != "observation-inputs.json", "Packaged client inputs")
    if name.startswith("assets/"):
        require(name in {"assets/guard-v1.bin", "assets/dexopt/baseline.prof",
                         "assets/dexopt/baseline.profm"}, "Unreviewed asset")
    if name.endswith(ARCHIVES) or data.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            seen = set()
            for info in z.infolist():
                path = info.filename
                require(not path.startswith("/") and ".." not in path.split("/") and
                        path not in seen and "\\" not in path, "Ambiguous archive path")
                seen.add(path)
                require(info.file_size <= min(MAX_ENTRY, budget[0]), "Archive entry too large")
                if not info.is_dir():
                    scan(path, z.read(info), depth + 1, budget)
            if name.endswith(".aar"):
                require({"classes.jar", "AndroidManifest.xml"} <= seen, "Incomplete AAR")
                check_library(z.read("AndroidManifest.xml"))
            if name.endswith(".apk"):
                require({"classes.dex", "AndroidManifest.xml", "resources.arsc"} <= seen,
                        "Incomplete APK")
            if name.endswith(".apk") or name.startswith("native-platform-") and name.endswith(".aar"):
                prefix = "lib" if name.endswith(".apk") else "jni"
                for abi in ABIS:
                    path = f"{prefix}/{abi}/libdetectany_native.so"
                    require(path in seen, f"Missing {abi} native library")
                    header = z.read(path)[:20]
                    require(header[:4] == b"\x7fELF" and header[18:20] ==
                            (b"\xb7\x00" if abi == "arm64-v8a" else b"\x28\x00"), "Wrong ELF architecture")
        return
    if name.rsplit("/", 1)[-1] == "libdetectany_native.so":
        paths = data.replace(b"\\", b"/")
        require(not any(marker in paths for marker in (
            b".debug_info", b".debug_line", b".zdebug_info", b".zdebug_line",
            b"/Users/", b"/home/", b"/core/native-platform/src/", b"/core/native-platform/.cxx/",
        )), "Native build metadata in public library")
    # The decoder itself contains the four-byte magic. Look for a populated table header.
    require(not re.search(rb"DPK[\x01\x02].{4}\x00[\x01-\x40]", data, re.S) and not any(t in data for t in TOKENS)
            and not POLICY.search(data)
            and not (b'\\"' in data and POLICY.search(data.replace(b'\\"', b'"')))
            and not (b'"\x00' in data and POLICY.search(data.replace(b"\x00", b""))),
            f"Private or retired marker in {name}")


def check_library(data):
    manifest = ET.fromstring(data)
    require(not any(e.tag.startswith("uses-permission") or e.tag == "queries" for e in manifest),
            "Library expands permissions or package visibility")


def android_tool(name):
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
    candidates = [p for p in (sdk / "build-tools").glob("*/" + name)
                  if re.fullmatch(r"\d+\.\d+\.\d+", p.parent.name)]
    return max(candidates, key=lambda p: tuple(map(int, p.parent.name.split("."))))


def manifest(path, role):
    aapt = android_tool("aapt2")
    xml = subprocess.check_output([aapt, "dump", "xmltree", "--file", "AndroidManifest.xml", path], text=True)
    require("E: queries" not in xml, "Package visibility expansion")
    permissions = subprocess.check_output([aapt, "dump", "permissions", path], text=True)
    expected = {"android.permission.INTERNET"}
    if role == "app":
        package = "com.detectany.app" + (".online" if path.name == "app-debug.apk" else "")
        expected |= {"android.permission.ACCESS_NETWORK_STATE", "android.permission.DETECT_SCREEN_RECORDING",
                     "android.permission.QUERY_ALL_PACKAGES",
                     package + ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"}
    actual = re.findall(r"^uses-permission[^:]*: name='([^']+)'", permissions, re.M)
    require(set(actual) == expected and len(actual) == len(expected), f"{role} permission mismatch")


def inspect(root, repository):
    verify(repository)
    for name in ("online-sdk/observation-inputs.json", "online-sdk/build.gradle.kts"):
        scan(name, (root / name).read_bytes())
    sources = ["app/src/main", "online-sdk/src/main", "shark-transport/src/online",
               "core/native-platform/src/main", "core/native-platform/src/online", "core/native-platform/src/debug",
               "protocol/collector-runtime/src/main", "protocol/wire/src/main", "tools/online-host/src/main",
               "online-sdk/build/generated/observationInputs", "protocol/wire/build/generated/proto"]
    for folder in sources:
        files = [p for p in (root / folder).rglob("*") if p.is_file()]
        require(files, f"Missing inputs in {folder}")
        for p in files:
            scan(p.relative_to(root / folder).as_posix(), p.read_bytes())
    outputs = sorted(p for p in repository.rglob("*") if p.suffix in (".jar", ".aar", ".pom"))
    for path in outputs:
        scan(path.name, path.read_bytes())
    for name, role in APKS.items():
        path = root / name
        scan(path.name, path.read_bytes())
        manifest(path, role)
        check_encoding(path)
    print("Public inputs, runtime, both ARM ABIs and three APKs checked. No retired inputs.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", type=Path)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    inspect(args.root, args.repository)
