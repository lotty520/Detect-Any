"""Bundle the two opt-in Maven repositories from local Gradle outputs only."""
import argparse
import hashlib
import io
from pathlib import Path
import shutil
import tempfile
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "build/pilot-distribution"
VERSION = "1.0.0-pilot"
ANDROID = {"collector-sdk", "native-platform", "collector-runtime", "wire"}
HOST = {"session-host", "evaluation-service", "admission", "engine-model",
        "strategy-engine", "formatter-engine", "wire"}
SIDES = {"android-debug": ANDROID, "java17": HOST}
AARS = {"collector-sdk": "collector-sdk", "native-platform": "core/native-platform"}
EXTERNAL = {"protobuf-javalite": ("com.google.protobuf", "4.33.5"),
            "kotlin-stdlib": ("org.jetbrains.kotlin", "2.0.21")}
# Each tuple describes the compile and runtime scopes in the generated POM.
EDGES = {
    "wire": ({"protobuf-javalite"}, set()),
    "collector-sdk": ({"wire", "kotlin-stdlib"}, {"native-platform", "collector-runtime"}),
    "native-platform": ({"kotlin-stdlib"}, set()),
    "collector-runtime": ({"wire"}, set()),
    "engine-model": (set(), set()),
    "admission": ({"engine-model", "wire"}, set()),
    "strategy-engine": ({"engine-model"}, set()),
    "formatter-engine": ({"engine-model"}, set()),
    "evaluation-service": ({"wire", "engine-model"}, {"admission", "strategy-engine", "formatter-engine"}),
    "session-host": ({"evaluation-service"}, set()),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def artifact(name, extension=None):
    ext = extension or ("aar" if name in AARS else "jar")
    return f"com/detectany/{name}/{VERSION}/{name}-{VERSION}.{ext}"


def check_pom(name, raw):
    pom = ET.fromstring(raw)
    def text(node, field, default=None):
        return node.findtext("{*}" + field, default)
    require((text(pom, "groupId"), text(pom, "artifactId"), text(pom, "version")) ==
            ("com.detectany", name, VERSION), "Unexpected Maven coordinates")
    require(text(pom, "packaging", "jar") == artifact(name).split(".")[-1], "Incorrect packaging")
    require(all(child.tag.split("}")[-1] in {"modelVersion", "groupId", "artifactId", "version",
                "packaging", "dependencies"} for child in pom), "Unexpected POM section")
    actual = []
    for edge in pom.findall("{*}dependencies/{*}dependency"):
        dep = text(edge, "artifactId")
        require((text(edge, "groupId"), text(edge, "version")) == EXTERNAL.get(dep, ("com.detectany", VERSION)),
                "Unexpected dependency coordinates")
        actual.append((dep, text(edge, "scope")))
    expected = [(dep, scope) for scope, deps in zip(("compile", "runtime"), EDGES[name]) for dep in deps]
    require(sorted(actual) == sorted(expected), f"Unexpected dependencies of {name}")


def check_binary(name, raw):
    def contents(archive):
        paths = archive.namelist()
        require(len(set(paths)) == len(paths), "Duplicate binary entry")
        return {p for p in paths if not p.endswith("/")}

    with zipfile.ZipFile(io.BytesIO(raw)) as jar:
        paths = contents(jar)
        resources = {"META-INF/MANIFEST.MF"}
        if name == "wire":
            resources.update({"detectany/v1.registry", "detectany/v1.fields"})
            resources.update(f"detectany/{part}-trial.fields" for part in
                             ("app", "endpoint", "memory", "mount", "platform", "runtime"))
        if name in AARS:
            require(b"uses-permission" not in jar.read("AndroidManifest.xml"), "Unexpected permission")
            expected = {"R.txt", "AndroidManifest.xml", "classes.jar",
                        "META-INF/com/android/build/gradle/aar-metadata.properties"}
            if name == "native-platform":
                expected.update(f"jni/{abi}/libdetectany_native.so" for abi in ("arm64-v8a", "armeabi-v7a"))
            require(paths == expected, "Unexpected Android archive contents")
            with zipfile.ZipFile(io.BytesIO(jar.read("classes.jar"))) as classes:
                paths = contents(classes)
            resources = {f"META-INF/{name}_debug.kotlin_module"}
        namespace = {"collector-sdk": "sdk", "native-platform": "core/nativeplatform",
                     "collector-runtime": "collector", "wire": "protocol", "session-host": "session",
                     "evaluation-service": "evaluation"}.get(name, "engine")
        bytecode = {p for p in paths if p.endswith(".class")}
        require(bytecode and all(p.startswith("com/detectany/" + namespace + "/") and
                not p.endswith("Test.class") and ".." not in p for p in bytecode),
                f"Unexpected classes in {name}")
        require(paths - bytecode == resources, f"Unexpected resources in {name}")


def manifest(files):
    return "".join(f"{hashlib.sha256(files[p]).hexdigest()}  {p}\n" for p in sorted(files)).encode()


def verify(path, side):
    expected = {artifact(m, ext) for m in SIDES[side] for ext in (None, "pom")}
    with zipfile.ZipFile(path) as archive:
        require(sorted(archive.namelist()) == sorted(expected | {"SHA256SUMS"}), "Incorrect repository contents")
        require(sum(i.file_size for i in archive.infolist()) <= 64 * 1024 * 1024, "Repository too large")
        files = {p: archive.read(p) for p in expected}
        require(archive.read("SHA256SUMS") == manifest(files), "Checksum mismatch")
    for name in SIDES[side]:
        check_pom(name, files[artifact(name, "pom")])
        check_binary(name, files[artifact(name)])
    return files


def archive_path(side):
    return DIST / f"detectany-{side}-{VERSION}.zip"


def bundle(side, path=None):
    files = {}
    for name in SIDES[side]:
        build = ROOT / AARS.get(name, "protocol/" + name) / "build"
        binary = (build / "outputs/aar" / f"{name}-debug.aar" if name in AARS else
                  build / "libs" / f"{name}-{VERSION}.jar")
        files[artifact(name)] = binary.read_bytes()
        files[artifact(name, "pom")] = (build / "publications/pilot/pom-default.xml").read_bytes()
    path = path or archive_path(side)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as work:
        temp = Path(work) / path.name
        with zipfile.ZipFile(temp, "w") as out:
            files["SHA256SUMS"] = manifest(files)
            for entry, data in sorted(files.items()):
                out.writestr(zipfile.ZipInfo(entry), data)
        verify(temp, side)
        temp.replace(path)
    return path


def repositories(paths=None):
    if paths is None:
        paths = {side: archive_path(side) for side in SIDES}
    repos = {side: verify(paths[side], side) for side in SIDES}
    for key in (artifact("wire"), artifact("wire", "pom")):
        require(repos["android-debug"][key] == repos["java17"][key], "Different wire artifacts")
    return repos


def verify_http_service(path):
    with zipfile.ZipFile(path) as jar:
        names = sorted(p for p in jar.namelist() if not p.endswith("/"))
        require(names == ["META-INF/MANIFEST.MF", "com/detectany/http/SharkHttpService.class"],
                "Unexpected HTTP adapter contents")


def verify_transport(path):
    with zipfile.ZipFile(path) as aar:
        require(sorted(aar.namelist()) == sorted(["R.txt", "AndroidManifest.xml", "classes.jar",
                "META-INF/com/android/build/gradle/aar-metadata.properties"]), "Unexpected transport archive")
        require(b"uses-permission" not in aar.read("AndroidManifest.xml"), "Transport permission")
        with zipfile.ZipFile(io.BytesIO(aar.read("classes.jar"))) as classes:
            names = sorted(p for p in classes.namelist() if not p.endswith("/"))
            require(names == sorted(f"com/detectany/transport/SharkTransport{suffix}.class"
                    for suffix in ("", "$1", "$Credentials", "$Session")), "Unexpected transport classes")
            for name in names:
                data = classes.read(name)
                require(not any(b"com/detectany/" + p in data for p in
                        (b"sdk/", b"collector/", b"session/", b"engine/", b"http/", b"evaluation/")),
                        "Unexpected transport dependency")


def stage(backend=None, http_service=None, https_transport=None):
    require(https_transport is None or http_service is not None, "HTTPS requires the Shark service")
    require(http_service is None or backend is not None, "HTTP requires the independent backend")
    # Fresh directory, fixed filenames. Never copy the producer settings, local.properties or local lists.
    DIST.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="consumer-", dir=DIST))
    if backend is None:
        repos = repositories()
    else:
        # Do not replace the locally certified archives or resolve a missing external host locally.
        archives = work / "archives"
        archives.mkdir()
        paths = {side: archives / archive_path(side).name for side in SIDES}
        shutil.copyfile(backend, paths["java17"])
        bundle("android-debug", paths["android-debug"])
        repos = repositories(paths)
        if http_service is not None:
            paths["http"] = archives / "shark-http-service.jar"
            shutil.copyfile(http_service, paths["http"])
            verify_http_service(paths["http"])
        if https_transport is not None:
            paths["transport"] = archives / "shark-transport.aar"
            shutil.copyfile(https_transport, paths["transport"])
            verify_transport(paths["transport"])
        (archives / "SHA256SUMS").write_bytes(manifest({p.name: p.read_bytes() for p in paths.values()}))
    for side, files in repos.items():
        for key, data in files.items():
            target = work / side / key
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    tools = Path("tools/pilot-binaries")
    fixture = Path("protocol/session-host/src/test/java/com/detectany/fixture")
    def copy(src, dest):
        dst = work / dest
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / src, dst)

    for name in ("build.gradle.kts", "gradle/libs.versions.toml", "pilot-collector/build.gradle.kts",
                 "data/signature/src/fixtures/kotlin/com/detectany/fixtures/PublicReaderTable.kt",
                 "data/signature/src/main/resources/com/detectany/signatures/bundled.json"):
        copy(name, name)
    for name in ("main", "androidTest"):
        path = Path("pilot-collector/src") / name
        shutil.copytree(ROOT / path, work / path)
    (work / "gradle.properties").write_text("android.useAndroidX=true\norg.gradle.jvmargs=-Xmx3g\n")
    copy(tools / "settings.gradle.kts", "settings.gradle.kts")
    for name in ("settings.gradle.kts", "build.gradle.kts", "src/main/java/com/detectany/demo/OfflineHost.java"):
        copy(tools / "host" / name, Path("host") / name)
    copy(fixture / "SyntheticFullProfile.java", "host/src/main/java/com/detectany/fixture/SyntheticFullProfile.java")
    copy(fixture / "SyntheticFullSamples.java", "pilot-collector/src/test/java/com/detectany/fixture/SyntheticFullSamples.java")
    copy(tools / "client/BinarySessionTest.java", "pilot-collector/src/test/java/com/detectany/demo/BinarySessionTest.java")
    copy(tools / "quick/SyntheticQuick.java", "pilot-collector/src/test/java/com/detectany/demo/SyntheticQuick.java")
    if http_service is not None:
        copy(tools / "http/HttpHost.java", "host/src/main/java/com/detectany/demo/HttpHost.java")
        for name in ("LocalSharkClient.java", "HttpSessionTest.java"):
            copy(tools / "http" / name, "pilot-collector/src/test/java/com/detectany/demo/" + name)
    if https_transport is not None:
        copy(tools / "http/TlsHost.java", "host/src/main/java/com/detectany/demo/TlsHost.java")
        copy(tools / "http/TlsSessionTest.java", "pilot-collector/src/test/java/com/detectany/demo/TlsSessionTest.java")
    return work


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "verify", "stage"])
    parser.add_argument("--backend", type=Path, help="Use an independent Java repository ZIP for staging")
    parser.add_argument("--http-service", type=Path, help="Add the trusted loopback adapter to the test host")
    parser.add_argument("--https-transport", type=Path, help="Exercise a separate Android HTTPS AAR in JVM tests")
    args = parser.parse_args()
    if args.backend is not None and args.action != "stage":
        parser.error("--backend requires stage")
    if args.http_service is not None and args.backend is None:
        parser.error("--http-service requires --backend")
    if args.https_transport is not None and args.http_service is None:
        parser.error("--https-transport requires --http-service")
    if args.action == "build":
        for target in SIDES:
            path = bundle(target)
            print(f"{path.name}  {path.stat().st_size} bytes  {hashlib.sha256(path.read_bytes()).hexdigest()}")
    if args.action == "stage":
        print(stage(args.backend, args.http_service, args.https_transport).relative_to(ROOT))
    else:
        repositories()
