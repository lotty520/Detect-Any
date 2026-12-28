"""No adb or device input. JVM projections, real loopback HTTPS and the ordinary control protocol."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import json
import argparse
from pathlib import Path
import secrets
import socket
import ssl
import struct
import tempfile
import time
from uuid import uuid4

from local_l2_profile import profile
from plain_batch import DISPLAY, FIELDS, PURPOSE, Scope, schedule
from plain_device import Peer
from plain_host import control, identity, pair, take
from plain_preflight import DEVICES, POLICY, SIZES, check
from plain_shark import Listener, child, compile_host
from plain_report import Matrix, review


def submit(tls, port, token, frame, scan, resolved, seconds):
    check(1 <= len(frame) <= 16384 and seconds > 0)
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=seconds)
    try:
        conn.request("POST", "/v2/collections", body=frame, headers={
            "Authorization": "Bearer " + token.decode(), "Content-Type": "application/x-protobuf",
            "X-Summary-Version": "2", "Connection": "close"})
        response = conn.getresponse()
        check(response.status == 200 and response.getheader("Content-Type") == "application/json")
        raw = response.read(1025)
        check(0 < len(raw) <= 1024 and int(response.getheader("Content-Length")) == len(raw))
        value = json.loads(raw)
        check(set(value) == {"outputVersion","scanId","tier","decision","policyCoverage","risk","coverage"})
        check(value["outputVersion"] == 2 and value["scanId"] == scan.hex() and value["tier"] == "L2")
        check(value["decision"] == "DECIDED" and value["policyCoverage"] == "INCOMPLETE")
        risk = value["risk"]
        check("riskCodes" not in risk and risk["categories"] == sorted(set(risk["categories"])))
        complete = sum(a == b for a, b in zip(resolved, SIZES))
        check(value["coverage"] == dict(planned=12, complete=complete, partial=12-complete,
                                        restricted=0, unavailable=0, unconfigured=0))
        return hashlib.sha256(raw).digest()
    finally:
        conn.close()


def simulate_process(first, scope, proof, tls, service, source):
    with socket.create_connection(("127.0.0.1", scope.control), timeout=15) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with tls.wrap_socket(sock, server_hostname="127.0.0.1") as pipe:
            pipe.sendall(proof)
            check(struct.unpack(">I?",take(pipe,5)) == (scope.port, first.busy))
            for i in range(11):
                pipe.sendall(bytes([i]))
                check(take(pipe,1) == bytes([49]))
                t = [time.monotonic_ns()]
                action = 1 if first.device == "pixel" else 2
                t.append(time.monotonic_ns())
                source.stdin.write(bytes([action]))
                source.stdin.flush()
                size, = struct.unpack(">I",source.stdout.read(4))
                check(1 <= size <= 16384)
                frame = source.stdout.read(size)
                t.append(time.monotonic_ns())
                scan = source.stdout.read(16)
                resolved = source.stdout.read(12)
                check(len(scan) == 16 and len(resolved) == 12)
                t.append(time.monotonic_ns())
                pipe.sendall(bytes([50]))
                key = take(pipe,64)
                t.append(time.monotonic_ns())
                projection = submit(service,scope.port,key,frame,scan,resolved,min(5,7.5-(t[4]-t[0])/1e9))
                t.append(time.monotonic_ns())
                durations = [b-a for a,b in zip(t,t[1:])] + [t[-1]-t[0]]
                pipe.sendall(struct.pack(">B6Q",0,*durations) + resolved + projection)
            pipe.sendall(bytes([20]))
            check(take(pipe,1) == bytes([21]))


def rehearse(tmp, password, receive):
    tls = ssl.create_default_context(cafile=str(tmp / "plain_control.pem"))
    service = ssl.create_default_context(cafile=str(tmp / "shark_loopback.pem"))
    with child(tmp,"PlainHost",tmp,"0") as host, child(tmp,"com.detectany.online.PlainSamples") as source, \
            control(tmp) as channel, ThreadPoolExecutor(1) as pool:
        # Synthetic samples use a single public v26 configuration, not either phone's observations.
        shark = Listener(host, password, profile("23124RN87C",35))
        scope = Scope(uuid4(),int(time.time())+600,DEVICES,"0"*64,shark.port,channel[0].getsockname()[1],
                      PURPOSE,POLICY,FIELDS,DISPLAY,DISPLAY,220,440,("idle","busy"),"usb:https://127.0.0.1")

        @contextmanager
        def launch(first):
            proof = secrets.token_bytes(32)
            worker = pool.submit(simulate_process, first, scope, proof, tls, service, source)
            try:
                with pair(channel, proof, first, scope) as stream:
                    yield Peer(stream, proof, first, lambda expected: scope == expected, shark)
            finally:
                worker.result(timeout=20)

        schedule(scope,scope,lambda: False,launch,receive,directory=tmp / "synthetic-only")
        check((tmp / "synthetic-only" / scope.batch.hex).read_text().splitlines()[-1] == "complete 440 440")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new file for synthetic counters only")
    args = parser.parse_args()
    # The artificial profile declares four full items and all other items at least partial.
    floor = [1,1,1,1,4,6,1,5,3,1,1,1]
    matrix = Matrix("synthetic","0"*64,{d:floor for d in DEVICES})
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        compile_host(tmp, True)
        rehearse(tmp, identity(tmp), matrix.accept)
    matrix.data["clean"] = True
    matrix.data["controls"] = dict.fromkeys(DEVICES, True)
    # Frozen synthetic guard signature mismatch. Never approve a real result by matching it.
    matrix.data["reviews"]["pixel"] = {"205/100/A/110011":"expected"}
    result = review(matrix.data)
    if args.output:
        with args.output.open("x") as file:
            json.dump(matrix.data, file, separators=(",",":"))
    for name, row in result["groups"].items():
        print(name, row["attempts"], row["callbackRate"], row["attributionRate"], row["passed"])
    check(result["passed"] and matrix.count == 440)
    print("Synthetic rehearsal passed. Device attempts: 0")


if __name__ == "__main__":
    main()
