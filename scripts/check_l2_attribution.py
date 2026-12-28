"""Build an isolated observer for the pinned Shark sources. Synthetic inputs only."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SHARK = ROOT / "shark"
LIB = SHARK / "http-service/build/install/http-service/lib"
TEST = ROOT / "tools/online-host/device/audit"
PINS = {
    "Scoring": "59c93ab4d8cd5e16c0575ead1f717488648918f389c80331a79cd105a4836b58",
    "FullStrategy": "1a5113aef90a1dee8fd36c4173a70fbcedfbc0ecd3749258582bcc9c15233132",
    "OnlineEvaluation": "a6595e272ee3b5e41662af5900981871bb48f862407a465284cfd4b7ffb7b44c",
}


def read(name):
    module = "evaluation-service" if name == "OnlineEvaluation" else "strategy-engine"
    source, = (SHARK / module / "src/main/java").rglob(name + ".java")
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise ValueError("Review observer against updated Shark sources")
    return data.decode()


def replace(source, *edits):
    for before, after in edits:
        if source.count(before) != 1:
            raise ValueError("Unexpected audit insertion point")
        source = source.replace(before, after)
    return source


def scoring():
    source = replace(read("Scoring"),
        ("boolean full = rules != RULES;", """boolean full = rules != RULES;
        RiskAudit audit = full ? RiskAudit.begin() : null;"""),
        ("boolean excluded = contextOnly.contains(e);", """boolean excluded = contextOnly.contains(e);
            RiskAudit.Mark mark = audit == null ? null : audit.add(e, excluded);"""),
        ("if (!excluded || full) codes.merge", "if (!excluded || full) { codes.merge"),
        ("< 0 ? a : b);", "< 0 ? a : b); if (mark != null) mark.reported = true; }"),
        ("e.framework))) continue;", "e.framework))) { if (mark != null) mark.duplicate = true; continue; }"),
        ("domains.merge(e.domain(), weight, Integer::sum);", """domains.merge(e.domain(), weight, Integer::sum);
                if (mark != null) mark.weighted = true;"""),
        ('if (e.grade.equals("A")) conclusive = true;',
         'if (e.grade.equals("A")) { conclusive = true; if (mark != null) mark.participant = true; }'),
        ("(e.framework == null))) conclusive = true;",
         "(e.framework == null))) { conclusive = true; if (mark != null) audit.pair(mark, other); }"),
        ("middle.add(e);", "middle.add(e); if (mark != null) audit.remember(mark);"),
        ("if (rule != null) hits.add(rule);",
         "if (rule != null) { hits.add(rule); if (mark != null) mark.rule = rule.id; }"),
        ("conclusive |= sim && battery && sensors;", """boolean combined = sim && battery && sensors;
        conclusive |= combined;
        if (combined && audit != null) audit.triple();"""))
    # Keep each original predicate evaluated exactly once, including short-circuit OR.
    for flag in ("sim", "sensors", "battery"):
        start = flag + " |= "
        expr = source.split(start, 1)[1].split(";", 1)[0]
        source = replace(source, (start + expr + ";",
            f"if ({expr}) {{ {flag} = true; if (mark != null) mark.triple = true; }}"))
    return source


def evaluation():
    return replace(read("OnlineEvaluation"),
        ("public CollectionResultV1 evaluate(byte[] bytes) {", """public CollectionResultV1 evaluate(byte[] bytes) {
        return inspect(bytes, false).value();
    }
    public RiskAudit.Completed inspect(byte[] bytes, boolean enabled) {
        return inspect(bytes, enabled, () -> {});
    }
    public RiskAudit.Completed inspect(byte[] bytes, boolean enabled, Runnable before) {"""),
        ("Future<CollectionResultV1> work = workers.submit(() -> {", """Future<RiskAudit.Completed> work = workers.submit(() -> {
            try (RiskAudit audit = RiskAudit.open(enabled)) {
                before.run();"""),
        ("return Objects.requireNonNull(formatter.apply(decision));", """var value = Objects.requireNonNull(formatter.apply(decision));
                return new RiskAudit.Completed(value, audit == null ? null : audit.verify(full, policy, decision, value));
            }"""),
        ("CollectionResultV1 result = work.get", "RiskAudit.Completed result = work.get"),
        ("consumer.accept(result);", "consumer.accept(result.value());"))


def check_distribution():
    def check(archive):
        for name in archive.namelist():
            if name.endswith(".jar"):
                with zipfile.ZipFile(io.BytesIO(archive.read(name))) as jar:
                    check(jar)
            if name.endswith((".dex", ".class")):
                data = archive.read(name)
                if any(marker in data for marker in (b"RiskAudit", b"AuditSession", b"AuditActivity",
                                                      b"AuditRunnerTest", b"PRIVATE_MARKER", b"Nested audit",
                                                      b"PlainActivity;", b"PairingProvider;", b"PlainTrace;",
                                                      b"com.detectany.plain.pairing")):
                    raise ValueError("Observer found in distribution")

    version = "1.0.0-online-rc3"
    public = ROOT / "build/online-repository/com/detectany"
    paths = [public / mod / version / f"{mod}-{version}.aar" for mod in ("online-sdk", "native-platform")]
    paths.append(ROOT / "tools/online-host/build/outputs/apk/release/online-host-release-unsigned.apk")
    for path in paths + sorted(LIB.glob("*.jar")):
        with zipfile.ZipFile(path) as archive:
            check(archive)


def main():
    check_distribution()
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        for name, source in (("Scoring", scoring()), ("FullStrategy", read("FullStrategy")),
                             ("OnlineEvaluation", evaluation())):
            (dest / (name + ".java")).write_text(source)
        libs = str(LIB / "*")
        subprocess.run(["javac", "--release", "17", "-proc:none", "-cp", libs, "-d", tmp,
                        *dest.glob("*.java"), *TEST.glob("*.java"),
                        SHARK / "evaluation-service/src/testFixtures/java/com/detectany/fixture/OnlineProfile.java",
                        SHARK / "wire/src/onlineTest/java/com/detectany/fixture/OnlineFullSample.java"], check=True)
        patched = tmp + os.pathsep + libs
        run = subprocess.run(["java", "-cp", patched, "com.detectany.engine.RiskAuditTest", LIB],
                             capture_output=True, timeout=30)
        if run.returncode or run.stderr or run.stdout != b"PASS\n":
            raise ValueError("Synthetic audit failed or produced unexpected output")
        print("Synthetic audit passed")


if __name__ == "__main__":
    main()
