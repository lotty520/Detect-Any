"""Trusted v26 server-side binding for the isolated USB test, independent of the submitted frame."""
import hashlib
import json
from pathlib import Path
import re
import struct

TABLE = Path("data/signature/src/main/resources/com/detectany/signatures/bundled.json")
DIGEST = "bc76f2af06fad8eae7a2f8932391f093a2a9b9ef71ec93f849a03b24df4fa239"


def profile(model, api):
    raw = TABLE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST or model not in ("Pixel 8", "23124RN87C") or api < 29:
        raise ValueError("Unexpected public profile or platform")
    db = json.loads(raw)
    if db["version"] != 26 or [len(db[k]) for k in ("paths", "properties", "sockets")] != [33, 5, 6]:
        raise ValueError("Unexpected public table")
    # Match FullTrial.profile, MountTrial.Extended and EndpointTrial in the local comparison host.
    rows = []
    compilers = []
    for row in db["paths"]:
        path = row["path"]
        if path.startswith(("/data/data/", "/data/user/")):
            raise ValueError("Application paths forbidden")
        kind = ("MODULE" if path.rsplit("/", 1)[0] == "/sys/module" else
                "EXECUTABLE" if row["id"].startswith("path.su.") else "PATH")
        rows.extend([row["id"], row["confidence"], row["category"], row.get("framework"), kind])
        if re.fullmatch(r"/data/adb/modules/[A-Za-z0-9_][A-Za-z0-9._-]*", path):
            compilers.extend([row["framework"], row["category"]])
    for row in db["properties"]:
        rows.extend([row["id"], row["confidence"], row["category"], row.get("framework"), "PROPERTY"])
    for row in db["sockets"]:
        rows.extend([row["id"], row["confidence"], row["category"], row["framework"],
                     "file" if row["name"].startswith("/") else "abstract"])
    baseline = next((r for r in db["deviceBaselines"] if r["model"] == model), None)
    if baseline and list(baseline["stDev"]) != ["/dev", "/proc", "/sys"]:
        raise ValueError("Unexpected baseline order")
    legacy, = [r["framework"] for r in db["paths"] if r["id"] == "path.debug_ramdisk.magisk"]
    fs, = db["filesystems"]
    rows.extend([str(baseline["mountCountMin"]) if baseline else "", db["mountPair"]["framework"],
                 legacy, fs["id"], fs["framework"]])
    rows.extend(sorted(r["framework"] for r in db["systemCas"]))
    rows.extend(compilers)
    # ASCII fields use the DataInputStream.readUTF length prefix. No device readings enter this pipe.
    fields = [(v or "").encode("ascii") for v in rows]
    return b"".join(struct.pack(">H", len(v)) + v for v in fields)
