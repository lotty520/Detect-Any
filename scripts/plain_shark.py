"""One temporary Shark build with branch observation and monotonic phase timers."""
from contextlib import contextmanager
from dataclasses import dataclass
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from check_l2_attribution import SHARK, TEST, check_distribution, evaluation, read, replace, scoring
from plain_preflight import ROOT, LIBS, check, digest, preflight
from plain_host import BASE


def pinned(module, name, expected):
    path, = (SHARK / module / "src/main/java").rglob(name + ".java")
    check(digest(path) == expected)
    return path.read_text()


def sources():
    http = pinned("http-service", "SharkHttpService",
                  "1c7d87425980cf872515ff2624257ae3dfa8640fd937d3ded8814563487c563f")
    ingress = pinned("admission", "FullIngress",
                     "446e05e62561c9dd0b8abc5a2e7c0008401be732233cb586dacec0a8cfb607a9")
    return {
        "FullStrategy": read("FullStrategy"),
        "Scoring": scoring(),
        "SharkHttpService": replace(http,
            ("package com.detectany.http;", "package com.detectany.http; import com.detectany.engine.PlainTrace;"),
            ("new HttpsConfigurator(identity)", """new HttpsConfigurator(identity) {
                @Override public void configure(com.sun.net.httpserver.HttpsParameters p) {
                    PlainTrace.handshake(p.getClientAddress());
                    super.configure(p);
                }
            }"""),
            ("String path = exchange.getRequestURI()", """PlainTrace.headers(exchange.getRemoteAddress());
            String path = exchange.getRequestURI()"""),
            ("response = ((OnlineEvaluation) receiver).evaluate(body).clientSummaryJson(categories ? 2 : 1)",
             """var result = ((OnlineEvaluation) receiver).evaluate(body);
                    long encoding = System.nanoTime();
                    response = result.clientSummaryJson(categories ? 2 : 1)"""),
            ("} else if (receiver != null) {", """    PlainTrace.encoded(encoding, response);
                } else if (receiver != null) {""")),
        "FullIngress": replace(ingress, ("CollectionDecoder.onlineFull(bytes);",
            "CollectionDecoder.onlineFull(bytes); PlainTrace.current().decoded = System.nanoTime();")),
        "OnlineEvaluation": replace(evaluation(),
            ("return inspect(bytes, false).value();", "return inspect(bytes, PlainTrace.active()).value();"),
            ("long start = System.nanoTime();", """var trace = PlainTrace.current();
        trace.size = bytes.length;
        long start = trace.start = System.nanoTime();"""),
            ("Future<RiskAudit.Completed> work =", """trace.admitted = System.nanoTime();
        Future<RiskAudit.Completed> work ="""),
            ("OnlineDecision decision =", """long strategyStart = System.nanoTime();
            OnlineDecision decision ="""),
            ("var value = Objects.requireNonNull(formatter.apply(decision));", """long formatStart = System.nanoTime();
                trace.strategy = formatStart - strategyStart;
                var value = Objects.requireNonNull(formatter.apply(decision));
                long verifyStart = System.nanoTime();
                trace.format = verifyStart - formatStart;"""),
            ("return new RiskAudit.Completed(value, audit == null ? null : audit.verify(full, policy, decision, value));",
             """var snapshot = audit == null ? null : audit.verify(full, policy, decision, value);
                trace.observing = System.nanoTime() - verifyStart;
                return new RiskAudit.Completed(value, snapshot);"""),
            ("consumer.accept(result.value());", """long callbackStart = System.nanoTime();
            consumer.accept(result.value());
            trace.callback = System.nanoTime() - callbackStart;
            trace.observe(result.snapshot());"""))
    }


def classpath(tmp):
    return str(tmp) + os.pathsep + str(LIBS / "*")


def compile_host(tmp, synthetic=False):
    preflight()
    check_distribution()
    for name, content in sources().items():
        (tmp / (name + ".java")).write_text(content)
    additional = [TEST / "RiskAudit.java"]
    if synthetic:
        additional = [*TEST.glob("*.java"), BASE / "host/PlainSamples.java",
                      ROOT / "online-sdk/src/full/java/com/detectany/online/FullProjection.java",
                      ROOT / "protocol/session-host/src/test/java/com/detectany/fixture/SyntheticFullSamples.java",
                      SHARK / "evaluation-service/src/testFixtures/java/com/detectany/fixture/OnlineProfile.java",
                      SHARK / "wire/src/onlineTest/java/com/detectany/fixture/OnlineFullSample.java"]
    subprocess.run(["javac", "--release", "17", "-proc:none", "-cp", str(LIBS / "*"), "-d", tmp,
                    *tmp.glob("*.java"), BASE / "host/PlainHost.java", BASE / "host/PlainTrace.java",
                    TEST.parent / "LocalProfile.java", *additional], check=True)
    if synthetic:
        result = subprocess.run(["java", "-cp", classpath(tmp), "com.detectany.engine.RiskAuditTest", LIBS],
                                timeout=30, capture_output=True)
        check(result.returncode == 0 and result.stdout == b"PASS\n" and not result.stderr)


@contextmanager
def child(tmp, name, *args):
    with subprocess.Popen(["java", "-cp", classpath(tmp), name, *args], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            yield proc
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        check(proc.returncode == 0)


@dataclass(frozen=True)
class Consumption:
    kind: int
    verified: bool
    size: int
    resolved: tuple
    statuses: tuple
    phases: tuple
    projection: bytes
    evidence: tuple


def parse_evidence(data):
    if not data:
        return ()
    rows = []
    for item in data.decode("ascii").split(" "):
        match = re.fullmatch(r"([0-9]{3}),([0-9]{1,3}),([ABC])([01]{6})", item)
        check(match)
        code, source, grade, roles = match.groups()
        rows.append((int(code), int(source), grade, roles))
    return tuple(rows)


class Listener:
    def __init__(self, proc, password, profile):
        self.input = proc.stdin
        self.output = proc.stdout
        self.send(struct.pack(">H", len(password)) + password.encode() + profile)
        self.port, = struct.unpack(">I", self.output.read(4))
        check(1024 <= self.port <= 65535)

    def send(self, data):
        self.input.write(data)
        self.input.flush()

    def arm(self, slot, key):
        check(len(key) == 64)
        self.send(b"\x01" + key)
        check(self.output.read(1) == b"\x01")

    def result(self):
        self.send(b"\x02")
        state = self.output.read(1)
        if state == b"\x00":
            return None
        if state == b"\x02":
            return "consumed-unverified"
        check(state == b"\x01")
        kind, verified, size = struct.unpack(">B?I", self.output.read(6))
        counts = tuple(self.output.read(12))
        statuses = tuple(self.output.read(12))
        phases = struct.unpack(">8Q", self.output.read(64))
        projection = self.output.read(32)
        length, = struct.unpack(">H", self.output.read(2))
        evidence = self.output.read(length)
        check(len(evidence) == length)
        return Consumption(kind, verified, size, counts, statuses, phases, projection, parse_evidence(evidence))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        compile_host(Path(directory), True)
        print("Combined observer regression passed")
