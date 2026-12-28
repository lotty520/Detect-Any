"""Fail closed on private inputs or white-box entry points in the public RC3 build."""
import io
import re
import xml.etree.ElementTree as ET
import zipfile


def require(condition):
    if not condition:
        raise ValueError("Unexpected C5 resource, manifest or test surface")


def manifest(text, compiled=False):
    if compiled:
        tags = re.findall(r"^\s*E: ([\w-]+)", text, re.M)
        require(tags.count("uses-permission") == 1)  # caller checks INTERNET via aapt
        require(all(tag in {"manifest", "uses-sdk", "uses-permission", "application"} for tag in tags))
    else:
        tags = [node.tag for node in ET.fromstring(text).iter()]
        require(all(tag in {"manifest", "uses-sdk"} for tag in tags))
    require(tags and tags[0] == "manifest")


def code(data):
    for marker in (b"LocalAppCoverageTest", b"C5Baseline", b"expectedAppEvidence", b"c5Token",
                   b"risk-apps.json", b"LocalAppLists", b"PilotFullSdkDeviceTest", b"AppSdkRouteTest",
                   b"androidx/test/", b"org/junit/", b"com/detectany/fixture/"):
        require(marker not in data)


def public(archive, aar=False):
    names = archive.namelist()
    require(len(names) == len(set(names)))
    for name in names:
        require(not name.startswith(("assets/", "res/", "libs/")))
        require(not name.endswith(("risk-apps.json", "bundled.json")))
        if name.endswith(".jar"):
            require(aar and name == "classes.jar")
        if name.endswith(".dex"):
            require(not aar)
            code(archive.read(name))
    if aar:
        manifest(archive.read("AndroidManifest.xml"))
        with zipfile.ZipFile(io.BytesIO(archive.read("classes.jar"))) as jar:
            for name in jar.namelist():
                if name.endswith("/"):
                    continue
                require(name.endswith((".class", ".kotlin_module")))
                code(name.encode())
                code(jar.read(name))
