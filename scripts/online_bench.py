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

    print(f"测试宿主 SHA-256 为 `{record['harness']}`。")
    for group, title in enumerate(("空闲冷启动", "空闲暖态", "忙态冷启动", "忙态暖态")):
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
        print(f"尝试 {count}，失败 {failures}（{failures/count:.1%}），超时 {timeouts}（{timeouts/count:.1%}）。"
              f"业务回调 {len(server)}，明确阳性 {positive}，无风险码且未定性 {clear}，"
              f"有风险码且未定性 {other}，未判定 {undecided}。")
        if not ok:
            print("缺少成功样本。")
            continue
        labels = ["预检", "读取", "编码复核", "提交准备", "传输及摘要", "端到端", "回调排队"]
        metrics = {label: list(values) for label, values in zip(labels, zip(*(r["us"] for r in ok)))}
        metrics["本地合计"] = [sum(r["us"][:4]) for r in ok]
        for label, values in zip(("握手至首部", "解码", "事实准入", "策略", "格式化", "业务回调", "摘要编码"),
                                 zip(*(r["serverUs"] for r in server))):
            metrics[label] = list(values)
        cold = group % 2 == 0
        target = ((500, 60) if tier == "L1" else (2500, 1500))[int(not cold)]
        over = sum(n > target * 1000 for n in metrics["本地合计"])
        print(f"本地超过 {target} ms 共 {over}/{len(ok)} 次。")
        print("\n| 阶段 | P50 / P95 / P99 / 最大值 |\n|---|---|")
        for label, values in metrics.items():
            print(f"| {label} | {ms(ranks(values))} |")
        sizes = ranks(r["size"] for r in server)
        print("| 信封字节 | " + " / ".join(map(str, sizes)) + " |")
        if cold:
            print("\n冷启动端到端原值（ms）为 " + ms(metrics["端到端"]) + "。")
        from collections import Counter
        states = Counter(row["items"] for row in server)
        print("\n逐项覆盖组合及次数为 " + "、".join(f"`{key}` × {n}" for key, n in sorted(states.items())) + "。")


if __name__ == "__main__":
    root = Path("openspec/changes/verify-online-collection-release")
    print("""# 5.3 双机 SDK 受控 HTTPS 回环

仅从本目录 d5-*.json 统计文件复算。每机每档 20 个进程按空闲、忙态交替，每进程首轮冷、随后十轮暖。原始 us 依次为预检、读取、编码复核、提交准备、传输及摘要、端到端、L1 回调排队。serverUs 依次为握手至首部、解码、事实准入、策略、格式化、业务回调、摘要编码。原值单位微秒。下表以毫秒和字节报告，按最近秩取分位，端侧仅统计成功轮，服务端按可计量回调统计。各列分位不能相加。握手含首部传输，L2 为测试绑定。

覆盖字符 0 至 4 依次表示完整、部分、受限、不可用、未配置。L1 顺序为 11、12、13、14，L2 顺序为 1、2、3、4、6、7、8、9、10、11、12、100。checks 按空闲冷、空闲暖、忙冷、忙暖排列，列为未判定、明确阳性、未定性且无码、未定性且有码。首批中止另见 verification.md。""")
    for level in ("L1", "L2"):
        for device, label in (("pixel", "Pixel 8"), ("redmi", "Redmi 13C 5G")):
            print(f"\n## {label} {level}\n")
            report(json.loads((root / f"d5-{device}-{level}.json").read_text()), level)
