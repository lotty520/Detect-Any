"""Read-only L2 baseline. No adb, Android reader, socket or credentials."""
import hashlib
import json
from pathlib import Path

from local_l2_profile import DIGEST, TABLE
from online_bench import group_rows, ranks
from verify_online_device import check_candidate

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "openspec/changes/archive"
OLD = ARCHIVE / "2026-12-28-verify-online-collection-release"
AUDIT = ARCHIVE / "2026-12-28-diagnose-redmi-l2-risk-codes"
DEVICES = ("pixel", "redmi")
GROUPS = ("idle/cold", "idle/warm", "busy/cold", "busy/warm")
SLOTS = (1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 100)
SIZES = (33, 2, 13, 3, 4, 6, 10, 5, 3, 3, 7, 3)
POLICY = "android-l2-v26-r4"
INPUTS = {
    OLD / "d5-pixel-L2.json": "ee8d223123897f48e2d50a54853299a25d307906d7d343c8b6c158bd1139410d",
    OLD / "d5-redmi-L2.json": "c55f05a2f18d432df315d32484745b61c57bf3c7c7ec7c4bacc4bf2c1757feb0",
    AUDIT / "m5-counts.json": "4c79a5957b7d69cb83bd2577bbf6d25ff5fe2979dc856f0e7cf48f4c8cf8c14a",
    AUDIT / "verification.md": "cd4a161652f4ec82a60cce831fe8b12204337cd3238a4489cb565a79306a1e88",
}
LIBS = ROOT / "shark/http-service/build/install/http-service/lib"


def check(ok):
    if not ok:
        raise ValueError("Plain L2 contract mismatch")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def history():
    for path, expected in INPUTS.items():
        check(digest(path) == expected)
    check((AUDIT / "51a63d219a56423491c71c2830f483eb").read_text().splitlines()[-1] == "complete 6")
    result = {}
    for device in DEVICES:
        source = json.loads((OLD / f"d5-{device}-L2.json").read_bytes())
        for index, name in enumerate(GROUPS):
            rows = group_rows(source["rows"], index)
            n = 10 if index % 2 == 0 else 100
            check(len(rows) == sum(source["checks"][index]) == n)
            check(all(r["items"] == "111100100111" and sum(r["us"][:5]) == r["us"][5] for r in rows))
            result[f"{device}/{name}"] = [n, ranks([sum(r["us"][:4]) for r in rows]),
                                        ranks([r["us"][5] for r in rows])]
    return result


def preflight():
    check(Path.cwd().resolve() == ROOT)
    check_candidate(ROOT / "shark")
    check(digest(TABLE) == DIGEST)
    jars = {p.name: digest(p) for p in LIBS.glob("*.jar")}
    check(jars == json.loads((Path(__file__).with_name("plain_libraries.json")).read_bytes()))
    return history()


if __name__ == "__main__":
    print(json.dumps({"historicalOnly": preflight()}, indent=1))
