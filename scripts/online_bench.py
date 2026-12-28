"""Isolated D5 test instrumentation. Compile only temporary copies against the installed Shark jars."""
import json
import re
from pathlib import Path


def instrument(shark, directory):
    files = [Path("tools/online-host/device/Bench.java")]

    def copy(module, name, edits):
        original, = (shark / module / "src/main/java").rglob(name + ".java")
        source = original.read_text()
        for before, after in edits:
            if source.count(before) != 1:
                raise ValueError("Review D5 timing point in " + name)
            source = source.replace(before, after)
        target = directory / original.name
        target.write_text(source)
        files.append(target)

    copy("http-service", "SharkHttpService", [
        ("new HttpsConfigurator(identity)", """new HttpsConfigurator(identity) {
            @Override public void configure(com.sun.net.httpserver.HttpsParameters p) {
                bench.Bench.beginTls(p.getClientAddress());
                super.configure(p);
            }
        }"""),
        ('String path = exchange.getRequestURI()', 'bench.Bench.headers(exchange.getRemoteAddress()); String path = exchange.getRequestURI()'),
        ("response = ((OnlineEvaluation) receiver).evaluate(body).clientSummaryJson(categories ? 2 : 1)",
         """var result = ((OnlineEvaluation) receiver).evaluate(body);
             long encode = System.nanoTime();
             response = result.clientSummaryJson(categories ? 2 : 1)"""),
        ("} else if (receiver != null) {", "bench.Bench.row().json = System.nanoTime()-encode; } else if (receiver != null) {")
    ])
    copy("admission", "FullIngress", [
        ("CollectionDecoder.onlineFull(bytes);", "CollectionDecoder.onlineFull(bytes); bench.Bench.row().decoded = System.nanoTime();")
    ])
    copy("evaluation-service", "OnlineEvaluation", [
        ("long start = System.nanoTime();", """var sample = bench.Bench.row();
            sample.size = bytes.length;
            long start = sample.start = System.nanoTime();
            var input = profile == null ? CollectionDecoder.onlineQuick(bytes) : null;
            if (profile == null) sample.decoded = System.nanoTime();"""),
        ("Ingress.onlineQuick(CollectionDecoder.onlineQuick(bytes))", "Ingress.onlineQuick(input)"),
        ("Future<CollectionResultV1> work =", "sample.admitted = System.nanoTime(); Future<CollectionResultV1> work ="),
        ("OnlineDecision decision =", "long begin = System.nanoTime(); OnlineDecision decision ="),
        ("return Objects.requireNonNull(formatter.apply(decision));", """long formatted = System.nanoTime();
            sample.strategy = formatted - begin;
            var formattedResult = Objects.requireNonNull(formatter.apply(decision));
            sample.format = System.nanoTime()-formatted;
            return formattedResult;"""),
        ("consumer.accept(result);", """long callback = System.nanoTime();
            consumer.accept(result);
            sample.callback = System.nanoTime()-callback;
            bench.Bench.count(result);""")
    ])
    return files


def parse_batch(output, tier, parse_counts):
    rows = []
    for row in re.findall(r"RC3 L[12] [^\r\n]+", output):
        if not row.startswith("RC3 " + tier + " "):
            raise RuntimeError("Wrong tier")
        if re.fullmatch(r"RC3 L[12] failure=[A-Z_]+", row):
            rows.append({"failure": row.split("=")[1]})
        else:
            coverage, times = parse_counts(row, tier)
            rows.append({"coverage": coverage, "us": times})
    if len(rows) != 11:
        raise RuntimeError("Incomplete process results")
    return rows


def finish(rows, server, tier):
    lines = server.decode("ascii").splitlines()
    if len(rows) != 220 or len(lines) != 224:
        raise RuntimeError("Incomplete benchmark")
    totals = [0] * 4
    for index, (row, line) in enumerate(zip(rows, lines)):
        if line == "-" and "failure" in row:
            continue
        if not re.fullmatch(r"[0-4]+(?: [0-9]+){8}", line):
            raise RuntimeError("Invalid server counters")
        states, *numbers = line.split()
        values = list(map(int, numbers))
        if (not 1 <= values[0] <= 16384 or len(states) != (4 if tier == "L1" else 12)
                or "coverage" in row and row["coverage"] != [states.count(str(i)) for i in range(5)]):
            raise RuntimeError("Inconsistent device and server coverage")
        row.update(items=states, size=values[0], serverUs=values[1:])
        totals[(index // 11 % 2) * 2 + int(index % 11 != 0)] += 1
    checks = [json.loads(line) for line in lines[-4:]]
    for group, total in zip(checks, totals):
        if len(group) != 4 or any(type(n) is not int or n < 0 for n in group) or sum(group) != total:
            raise RuntimeError("Inconsistent callback counts")
    return {"rows": rows, "checks": checks}


def ranks(values):
    ordered = sorted(values)
    return [ordered[(len(ordered) * pct + 99) // 100 - 1] for pct in (50, 95, 99, 100)]


def group_rows(rows, group):
    if len(rows) != 220 or group not in range(4):
        raise ValueError("Expected 20 complete processes")
    return [row for i, row in enumerate(rows)
            if (i // 11 % 2) * 2 + int(i % 11 != 0) == group]


def report(record, tier):
    """Render a retained counter file without touching either device."""
    def ms(values):
        return " / ".join(f"{us / 1000:.3f}" for us in values)

    print(f"Test host SHA-256 `{record['harness']}`.")
    for group, title in enumerate(("Idle cold start", "Idle warm calls", "Busy cold start", "Busy warm calls")):
        rows = group_rows(record["rows"], group)
        count = len(rows)
        ok = [r for r in rows if "us" in r]
        server = [r for r in rows if "serverUs" in r]
        failures = count - len(ok)
        timeouts = sum(r.get("failure") == "TIMEOUT" for r in rows)
        undecided, positive, clear, other = record["checks"][group]
        if len(server) != undecided + positive + clear + other:
            raise ValueError("Server counters do not match the sample")
        print(f"\n### {title}\n")
        print(f"{count} attempts, {failures} failures ({failures/count:.1%}), "
              f"{timeouts} timeouts ({timeouts/count:.1%}). {len(server)} callbacks, "
              f"{positive} conclusive positives, {clear} inconclusive without codes, "
              f"{other} inconclusive with codes, {undecided} undecided.")
        if not ok:
            print("No successful samples.")
            continue
        labels = ["Preflight", "Read", "Encode and verify", "Prepare", "Transport and summary", "End to end", "Callback queue"]
        metrics = {label: list(values) for label, values in zip(labels, zip(*(r["us"] for r in ok)))}
        metrics["Local total"] = [sum(r["us"][:4]) for r in ok]
        for label, values in zip(("Handshake to headers", "Decode", "Admission", "Policy", "Format", "Business callback", "Summary encoding"),
                                 zip(*(r["serverUs"] for r in server))):
            metrics[label] = list(values)
        cold = group % 2 == 0
        target = ((500, 60) if tier == "L1" else (2500, 1500))[int(not cold)]
        over = sum(n > target * 1000 for n in metrics["Local total"])
        print(f"Local time exceeded {target} ms in {over}/{len(ok)} calls.")
        print("\n| Stage | P50 / P95 / P99 / Maximum |\n|---|---|")
        for label, values in metrics.items():
            print(f"| {label} | {ms(ranks(values))} |")
        sizes = ranks(r["size"] for r in server)
        print("| Envelope bytes | " + " / ".join(map(str, sizes)) + " |")
        if cold:
            print("\nCold start end-to-end samples (ms) " + ms(metrics["End to end"]) + ".")
        from collections import Counter
        states = Counter(row["items"] for row in server)
        print("\nCoverage patterns and counts " + ", ".join(f"`{key}` × {n}" for key, n in sorted(states.items())) + ".")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Summarize four local D5 counter files.")
    parser.add_argument("directory", nargs="?", type=Path,
                        default=Path(__file__).resolve().parents[1] /
                        "openspec/changes/archive/2026-12-28-verify-online-collection-release")
    root = parser.parse_args().directory
    if not all((root / f"d5-{device}-{tier}.json").is_file()
               for device in ("pixel", "redmi") for tier in ("L1", "L2")):
        parser.error("Provide a directory containing all four local d5-{pixel,redmi}-{L1,L2}.json files.")
    print("""# 5.3 SDK loopback over HTTPS on two devices

Each device and tier uses 20 processes alternating idle and busy loads, with one cold and
ten warm calls per process. Client timings cover successful calls. Server timings cover
measured callbacks. Tables show nearest-rank percentiles in milliseconds and bytes from
the local counters (raw timings in microseconds). Do not add percentiles. The handshake
includes header transfer. L2 uses a test binding.

Coverage digits 0 to 4 mean complete, partial, restricted, unavailable and unconfigured.
L1 order is 11, 12, 13, 14. L2 order is 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 100.
The interrupted batch is recorded separately in the verification notes.""")
    for level in ("L1", "L2"):
        for device, label in (("pixel", "Pixel 8"), ("redmi", "Redmi 13C 5G")):
            print(f"\n## {label} {level}\n")
            report(json.loads((root / f"d5-{device}-{level}.json").read_text()), level)
