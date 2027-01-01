"""Check the exact published runtime set and L3 encoding markers before host tests."""
import argparse
import hashlib
import io
from pathlib import Path
import re
from xml.etree import ElementTree
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.search(r'^online = "([^"]+)"', (ROOT / "gradle/libs.versions.toml").read_text(), re.M)[1]
MODULES = {"online-sdk": "aar", "native-platform": "aar", "wire": "jar", "collector-runtime": "jar"}


RUNTIME = {"online-sdk": {"native-platform", "collector-runtime"}, "collector-runtime": {"wire"},
           "native-platform": set(), "wire": set()}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_upload(archive, session):
    index = "detectany-upload.fp"
    require(archive.namelist().count(index) == 1, "Missing or duplicate upload index")
    require(hashlib.sha256(archive.read(index)).hexdigest() ==
            "3ebe26fb2cf38a9b1d6ee7da330bc6cc5e2157ff71ea0184c5a1acbec344844e",
            "Wrong upload fingerprint index")
    require(b"X-Shark-Upload" in session and b"application/vnd.detectany.upload-v1" in session,
            "Missing negotiated upload path")


def check_encoding(path):
    with zipfile.ZipFile(path) as archive:
        if path.suffix == ".aar":
            with zipfile.ZipFile(io.BytesIO(archive.read("classes.jar"))) as classes:
                body = classes.read("com/detectany/online/HardwareProof.class")
                session = classes.read("com/detectany/online/CandidateSession.class")
                check_upload(classes, session)
                require(b"https://shark.pvxhome.com/v6/" in session and
                        not any(s in session for s in (b"/v4/", b"/v5/", b"127.0.0.1", b"localPort")),
                        f"{path.name}: wrong or mixed client routes")
                frame = classes.read("com/detectany/sources/SourceFrame.class")
                require(b"DetectAny/L3/v6/" in frame and b"observations-v6" in frame,
                        "Missing v6 challenge or media type")
        else:
            body = b"".join(archive.read(n) for n in archive.namelist() if re.fullmatch(r"classes\d*\.dex", n))
            check_upload(archive, body)
            require(b"DetectAny/L3/v6/" in body and b"observations-v6" in body and
                    b"https://shark.pvxhome.com/v6/" in body, f"{path.name}: missing v6 session")
    for token in (b"ro.boot.flash.locked", b"SECURITY_PATCH", b"ro.product.first_api_level"):
        require(token in body, f"{path.name}: missing L3 binding")
    require(not any(marker in body for marker in (b"DetectAny/L3/v1/", b"DetectAny/L3/v2/")), f"{path.name}: stale challenge")


def verify(repo):
    group = repo / "com/detectany"
    paths = {name: group / name / VERSION / f"{name}-{VERSION}.{ext}" for name, ext in MODULES.items()}
    actual = {f for f in group.rglob("*") if f.suffix in (".jar", ".aar", ".pom")}
    require(actual == set(paths.values()) | {p.with_suffix(".pom") for p in paths.values()},
            "Candidate must contain only the four expected runtime artifacts and POMs")
    for name, path in paths.items():
        pom = ElementTree.parse(path.with_suffix(".pom")).getroot()
        require([pom.findtext("{*}" + field) for field in ("groupId", "artifactId", "version")]
                == ["com.detectany", name, VERSION], f"{name}: inconsistent coordinates")
        actual_deps = []
        for dep in pom.findall(".//{*}dependency"):
            if dep.findtext("{*}groupId") == "com.detectany":
                actual_deps.append(dep.findtext("{*}artifactId"))
                require(dep.findtext("{*}artifactId") in paths and dep.findtext("{*}version") == VERSION,
                        f"{name}: wrong runtime dependency")
        require(sorted(actual_deps) == sorted(RUNTIME[name]), f"{name}: incomplete or unexpected dependency graph")
    with zipfile.ZipFile(paths["wire"]) as wire:
        codec = wire.read("com/detectany/protocol/ObservationV4.class")
        require(b"DetectAny/L3/v4/" in codec, "Missing v4 challenge in runtime")
    check_encoding(paths["online-sdk"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", type=Path)
    parser.add_argument("--apk", action="append", type=Path, default=[])
    args = parser.parse_args()
    verify(args.repository)
    for apk in args.apk:
        check_encoding(apk)
    print(VERSION, "runtime set and L3 markers verified", len(args.apk), "APKs")
