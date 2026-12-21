"""Replay redacted L2 evidence and render the true-positive matrix offline."""

from __future__ import annotations

import collections
import datetime
import pathlib
import re
import sys

import tp_certify as tp
from tp_certify import require

FIELDS = set("""
    schema plan run date source method model api abi apk testApk policy rules db
    coverage score conclusive count exit checks hits cases combination
""".split())
VERSION = r"v?[0-9]{1,12}(?:\.[0-9]{1,8}){0,4}(?:-(?:r|rc|beta)?[0-9]{1,8})?"
CASE_IDS = {f"{key}.{layer}" for key in tp.TARGETS for layer in tp.LAYERS}
HIT, MISS, PENDING, INVALID, NA = "已命中", "未命中", "待验证", "无效", "不适用"


def _matches(value: object, pattern: str) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(pattern, value))


def _date(value: object) -> None:
    require(_matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}"), "日期格式错误")
    try:
        datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise tp.InputError("日期非法") from exc


def _facts(fact: dict, combo: bool) -> None:
    versions = ("susfs", "shamiko") if combo else ("version",)
    fields = {"id", "full"} if combo else {"enabled", "available"}
    require(isinstance(fact, dict) and set(fact) == {*fields, *versions, "proof"},
            "独立证据字段错误")
    for key in versions:
        require(fact[key] is None or _matches(fact[key], VERSION), "目标版本非法")
    require(fact["proof"] is None or _matches(fact["proof"], r"E-[0-9]{3,8}"),
            "独立证据引用非法")
    for key in fields - {"id"}:
        require(fact[key] is None or type(fact[key]) is bool, "确认状态非法")


def _observation(row: dict, allowed: set[str]) -> None:
    hits = row["hits"]
    require(isinstance(hits, list) and all(isinstance(h, str) and h in allowed
            for h in hits) and hits == sorted(set(hits)), "命中列表非法")
    valid = row["coverage"] != "INVALID"
    score, verdict, count = row["score"], row["conclusive"], row["count"]
    if valid:
        require(type(score) is int and 0 <= score <= 100 and type(verdict) is bool
                and type(count) is int and count >= len(hits), "观测结果非法")
    else:
        require(not hits and score is verdict is count is None, "无效样本含观测")
    gate = row["checks"]
    code = 2
    if gate is not None:
        require(isinstance(gate, dict) and set(gate) == {
            "items", "minScore", "mustConclusive"}, "单机配置字段错误")
        tp.validate_gate(gate)
        items = gate["items"]
        require(isinstance(items, dict) and items, "缺单机核准项")
        for label, result in items.items():
            require(label in allowed or _matches(label, r"#[1-9][0-9]*\([ABC]\)"),
                    "未脱敏必检项")
            if valid:
                require(type(result) is bool and
                        (label not in allowed or result == (label in hits)),
                        "必检项与命中列表不符")
            else:
                require(result is None, "无效样本含必检项结论")
        if valid:
            require(count >= len(hits) + sum(v for k, v in items.items()
                                             if k not in allowed), "命中数量异常")
            code = int(not (all(items.values()) and tp.captured(gate, score, verdict)))
    require(type(row["exit"]) is int and row["exit"] == (code if valid else 3),
            "核准退出码矛盾")


def _validate(row: dict, data: dict) -> None:
    schema = row.get("schema")
    require(type(schema) is int and schema in (1, 2)
            and set(row) == (FIELDS | {"apatchDiagnostic"} if schema == 2 else FIELDS)
            and row["plan"] == tp.fingerprint(data), "样本字段、版本或计划不一致")
    require(_matches(row["run"], r"[0-9a-f]{32}") and all(
        _matches(row[k], r"[0-9a-f]{64}") for k in ("apk", "testApk")), "轮次或构建非法")
    _date(row["date"])
    if row["policy"] is not None:
        _date(row["policy"])
    require(all(row[k] is None or (type(row[k]) is int and row[k] > 0)
                for k in ("rules", "db")), "规则或库版本错误")
    require(row["source"] in ("device", "history", "synthetic", "negative")
            and row["method"] == "instrumented-L2-v2"
            and row["coverage"] in ("COMPLETE", "C4_PLATFORM_LIMIT", "INVALID"),
            "来源、方式或覆盖非法")
    require(_matches(row["model"], r"[A-Za-z0-9 _+()-]{1,64}")
            and row["model"].strip() and type(row["api"]) is int
            and 24 <= row["api"] <= 999
            and row["abi"] in ("arm64-v8a", "armeabi-v7a", "x86", "x86_64"),
            "设备字段错误")
    _observation(row, tp.public_items(data))
    if schema == 2:
        tp.validate_diagnostic(row["apatchDiagnostic"], row["exit"] == 3, row["hits"])
    combo = row["combination"]
    if combo is not None:
        _facts(combo, True)
        require(combo["id"] == data["combination"]["id"], "组合不匹配")
    require(isinstance(row["cases"], dict) and row["cases"].keys() <= CASE_IDS,
            "案例未知")
    for name, fact in row["cases"].items():
        _facts(fact, False)
        target = name.split(".")[0]
        if combo and target in ("shamiko", "susfs") and combo[target] and fact["version"]:
            require(combo[target] == fact["version"], "组合版本冲突")


def _merge(records: list[dict], data: dict) -> list[dict]:
    runs = {}
    for row in records:
        _validate(row, data)
        base = dict(row, cases={})
        stored = runs.setdefault(row["run"], base)
        require(dict(stored, cases={}) == base, "轮次冲突")
        for name, fact in row["cases"].items():
            require(stored["cases"].setdefault(name, fact) == fact, "案例冲突")
    return [runs[key] for key in sorted(runs)]


def _combo_ready(row: dict) -> bool:
    combo = row["combination"]
    return bool(combo and all(combo.values()))


def _classify(row: dict, case: dict, layer: str, fact: dict,
              diag: dict | None) -> tuple[str, str]:
    if row["coverage"] == "INVALID":
        return INVALID, "整轮无效"
    if "na" in case:
        return NA, case["reference"]
    if row["api"] > case.get("maxApi", 999):
        return NA, f"API > {case['maxApi']}"
    if "pending" in case:
        return PENDING, case["pending"]
    if "C4" in case["channels"] and row["coverage"] == "C4_PLATFORM_LIMIT":
        return INVALID, "C4 PLATFORM_LIMIT"
    if fact["available"] is False:
        return INVALID, "通道不可用"
    if diag:
        if diag["outcome"] in ("NOT_RUN", "UNSUPPORTED"):
            return INVALID, diag["reason"]
        if diag["outcome"] == "UNKNOWN":
            return PENDING, "无可信诊断"
        if diag["context"] == "unknown" or not diag["channelProof"]:
            return PENDING, "环境或通道证明缺失"
    if not all((row["db"], row["rules"], row["policy"])):
        return PENDING, "策略、规则或库版本未核实"
    if not fact["version"] or not fact["proof"]:
        return PENDING, "目标版本或在场证据未核实"
    if fact["available"] is None:
        return PENDING, "通道未核实"
    if layer != "install" and not fact["enabled"]:
        return PENDING, "运行状态未核实"
    if layer == "hidden" and not _combo_ready(row):
        return PENDING, "组合未核实"
    missing = sorted(set(case["expect"]) - set(row["hits"]))
    return (MISS, "缺 " + ", ".join(missing)) if missing else (HIT, "全部满足")


def _rate(values: list[bool], threshold: bool = False) -> str:
    if not values:
        return "不可计算"
    n, total = sum(values), len(values)
    result = f"{n}/{total}（{100*n/total:g}%）"
    if threshold:
        result += " ≥85%" if n * 100 >= total * 85 else " <85%"
    return result


def _group_key(row: dict) -> str:
    fields = ("apk", "testApk", "policy", "rules", "db", "model", "api",
              "abi", "coverage", "method")
    key = {k: row[k] for k in fields}
    gate = row["checks"]
    if gate:
        key["profile"] = dict(gate, items=sorted(gate["items"]))
    if row["combination"]:
        key["combination"] = {k: v for k, v in row["combination"].items()
                              if k != "proof"}
    # Missing versions cannot establish equivalence across runs.
    if not all((row["policy"], row["rules"], row["db"])):
        key["unverified"] = row["run"]
    return tp.fingerprint(key)


def _group(rows: list[dict], data: dict, cells: dict) -> list[str]:
    device, details = [], []
    running = set()
    cases = collections.defaultdict(list)
    combos = collections.defaultdict(list)
    targets = collections.defaultdict(set)
    detected = collections.defaultdict(set)
    for row in rows:
        gate = row["checks"]
        missing = []
        if gate:
            missing = sorted(k for k, value in gate["items"].items() if value is False)
        if row["exit"] in (0, 1):
            device.append(row["exit"] == 0)
        details.append(f"- {row['run']} · {row['date']} · score={row['score']} "
                       f"conclusive={row['conclusive']} exit={row['exit']}"
                       + (" · 缺 " + ", ".join(missing) if missing else ""))
        diag = row.get("apatchDiagnostic")
        if diag:
            details.append(f"  - APatch · {diag['context']} · {diag['processAbi']} · "
                           f"{diag['outcome']} · {diag['reason']} · errno={diag['errno']} · "
                           f"通道 {diag['channelProof'] or '无引用'}")
        else:
            details.append("  - APatch 诊断未知（schema 1）")
        combo = row["combination"]
        config = ""
        if combo:
            config = f"susfs {combo['susfs']} + Shamiko {combo['shamiko']}"
            ready = _combo_ready(row) and all((row["policy"], row["rules"], row["db"]))
            status = INVALID if row["exit"] == 3 else PENDING
            if ready and row["exit"] != 3:
                ok = tp.captured(data["combination"], row["score"], row["conclusive"])
                combos[config].append(ok)
                status = "捕获" if ok else "未捕获"
            details.append(f"  - {config} · {combo['proof']} · {status}")
        for name, fact in sorted(row["cases"].items()):
            target, layer = name.split(".")
            case = data["targets"][target][layer]
            runtime = name == "apatch.runtime"
            status, why = _classify(row, case, layer, fact, diag if runtime else None)
            cells[name].add(status)
            scene = f"hidden {config}" if layer == "hidden" and combo else layer
            if runtime and diag:
                scene = f"runtime {diag['context']} {diag['processAbi']}"
            key = (scene, name, fact["version"] or "?")
            cases[key].append(status)
            if status in (HIT, MISS):
                targets[scene].add(target)
            if status == HIT:
                detected[scene].add(target)
            proof = fact["proof"] or "无引用"
            if layer == "runtime" and fact["version"] and fact["proof"] and fact["enabled"]:
                running.add(target)
                proof += " · 已确认运行"
            details.append(f"  - {name} · {key[2]} · {proof} "
                           f"· {status} · {why}")
    lines = [f"单机通过 {_rate(device)}"]
    if running:
        names = "、".join(name for key, name in tp.TARGETS.items() if key in running)
        lines.append(f"独立确认运行 {len(running)} 项（{names}）")
    if not combos:
        lines.append("组合捕获 不可计算")
    for config, values in sorted(combos.items()):
        lines.append(f"{config} 组合捕获 {_rate(values, True)}")
    for scene in sorted({k[0] for k in cases} or {"无案例"}):
        lines.append(f"{scene} 实测覆盖 {len(targets[scene])}/13，"
                     f"命中目标 {len(detected[scene])}/13")
    if not cases:
        lines.append("目标命中率 不可计算")
    for (scene, name, version), states in sorted(cases.items()):
        valid = [s == HIT for s in states if s in (HIT, MISS)]
        lines.append(f"{scene} · {name} · {version} 命中率 {_rate(valid)}，"
                     f"无效 {states.count(INVALID)}，待验证 {states.count(PENDING)}，"
                     f"不适用 {states.count(NA)}")
    return ["- " + line for line in lines] + [""] + details


def render(records: list[dict]) -> str:
    """Validate the entire batch before emitting deterministic Markdown."""
    data = tp.plan()
    groups = collections.defaultdict(list)
    cells = collections.defaultdict(set)
    details = []
    for row in _merge(records, data):
        if row["source"] != "device":
            details.append(f"- {row['run']} · {row['source']} · 不计入实测")
            continue
        groups[_group_key(row)].append(row)
    if not groups:
        details.append("单机通过、目标命中率与组合捕获均不可计算，实测覆盖 0/13")
    for key, rows in sorted(groups.items()):
        row = rows[0]
        details.extend(["", f"### {key[:12]} · {row['coverage']} · "
                        f"策略 {row['policy']} · 规则 {row['rules']} · 库 {row['db']}", ""])
        details.extend(_group(rows, data, cells))
    lines = ["| 目标 | 安装 | 运行 | 隐藏组合 |", "|---|---|---|---|"]
    for target, name in tp.TARGETS.items():
        values = [" / ".join(sorted(cells[f"{target}.{layer}"])) or PENDING
                  for layer in tp.LAYERS]
        lines.append("| " + " | ".join([name, *values]) + " |")
    return "\n".join(lines + [""] + details)


def main(args: list[str]) -> int:
    """Accept only local JSON files and fail closed on unsafe input."""
    try:
        print(render([tp.load(pathlib.Path(arg)) for arg in args]))
        return 0
    except tp.InputError as exc:
        print(f"ENV-ERROR: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
