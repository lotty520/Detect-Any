package com.detectany.engine;

import com.detectany.evaluation.OnlineEvaluation;
import com.detectany.fixture.OnlineFullSample;
import com.detectany.fixture.OnlineProfile;
import com.detectany.protocol.platformtrial.BoundSample;
import com.google.protobuf.ByteString;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import static com.detectany.engine.OnlineDecision.Policy.*;
import static com.detectany.engine.RiskAudit.State.*;

public final class RiskAuditTest {
    static void check(boolean ok) { if (!ok) throw new AssertionError(); }

    private static Evidence e(int source, String id, String grade, String category, int code) {
        return new Evidence(source, id, grade, category, null, code, List.of(1L));
    }

    private static RiskAudit.Snapshot score(Set<Evidence> context, Evidence... rows) {
        try (var audit = RiskAudit.open(true)) {
            var result = Scoring.full(new byte[16], AcceptedFacts.Coverage.COMPLETE, true, List.of(rows), context);
            var trace = audit.checkRows(result);
            check(trace.state() == VERIFIED);
            return trace;
        }
    }

    private static void branches() {
        var ca = new Evidence(2, "system_ca.fixture", "C", "NETWORK_MITM", "fixture", 603, List.of(2L));
        var mount = e(2, "mount.system_ca_tmpfs", "C", "NETWORK_MITM", 603);
        var extra = e(6, "context", "B", "NETWORK_MITM", 603);
        var trace = score(Set.of(extra), mount, ca, ca, extra);
        check(trace.codes().equals(Set.of(603)) && trace.rows().size() == 4);
        var rows = trace.rows();
        check(rows.stream().allMatch(r -> r.roles().reported()));
        check(!rows.get(0).roles().baseWeighted() && !rows.get(0).roles().contextOnly());
        check(rows.get(1).roles().baseWeighted() && score(Set.of(), mount).rows().get(0).roles().baseWeighted());
        check(rows.get(2).roles().deduplicated() && !rows.get(2).roles().baseWeighted());
        check(rows.get(3).source() == 6 && rows.get(3).grade().equals("B")
            && rows.get(3).roles().contextOnly() && !rows.get(3).roles().baseWeighted());
        var a = e(3, "prop.magisk_version", "B", "ROOT_USERSPACE", 101);
        var b = e(2, "mount.source_magisk", "B", "ROOT_USERSPACE", 101);
        var c = e(7, "fixture", "B", "HOOK", 102);
        var both = score(Set.of(), a, b);
        check(both.awarded().equals(Set.of("rule.magisk")));
        check(both.rows().stream().allMatch(r -> r.roles().bonusMatched() && !r.roles().conclusiveParticipant()));
        check(score(Set.of(), a, b, c).rows().stream().allMatch(r -> r.roles().conclusiveParticipant()));
        check(score(Set.of(), e(7,"single","A","HOOK",102)).rows().get(0).roles().conclusiveParticipant());
        var sim = e(11, "sim.all_absent", "C", "SIM_ANOMALY", 201);
        var battery = e(11, "battery.zero_temperature", "C", "EMULATOR", 202);
        var sensors = e(10, "emulator.sensors_absent", "C", "EMULATOR", 203);
        check(score(Set.of(), sim, battery).rows().stream().noneMatch(r -> r.roles().conclusiveParticipant()));
        var joint = score(Set.of(), sim, battery, sensors, mount).rows();
        check(joint.subList(0,3).stream().allMatch(r -> r.roles().conclusiveParticipant()));
        check(!joint.get(3).roles().conclusiveParticipant());
    }

    static byte[] frame(int number, boolean hit) throws Exception {
        var base = OnlineFullSample.frame(true, hit);
        byte[] scan = new byte[16];
        scan[0] = (byte)number;
        var id = ByteString.copyFrom(scan);
        var out = base.toBuilder().setScanId(id);
        for (int i = 0; i < base.getBlocksCount(); i++) {
            var block = base.getBlocks(i);
            if (!block.getPayload().isEmpty()) {
                var data = BoundSample.parseFrom(block.getPayload()).toBuilder().setScanId(id);
                out.setBlocks(i, block.toBuilder().setPayload(data.build().toByteString()));
            }
        }
        return out.build().toByteArray();
    }

    static RiskAudit.Completed compare(Path lib, byte[] frame, OnlineDecision.Policy policy) throws Exception {
        var baseline = Reference.original(lib, frame, policy.name());
        var calls = new ArrayList<CollectionResultV1>();
        try (var host = new OnlineEvaluation(OnlineProfile.create(), policy, calls::add)) {
            var off = host.evaluate(frame);
            var on = host.inspect(frame, true);
            check(calls.equals(List.of(off, on.value())));
            for (var value : calls) {
                check(baseline.equals(List.of(value.toJson(), value.clientSummaryJson(2))));
                check(!value.clientSummaryJson(2).contains("riskCodes") && value.coverage.planned == 12);
            }
            return on;
        }
    }

    private static void binding(Path lib) throws Exception {
        var clean = compare(lib, frame(1,false), FULL);
        check(clean.snapshot().state() == VERIFIED && clean.snapshot().codes().isEmpty());
        var hit = compare(lib, frame(2,true), FULL);
        check(hit.snapshot().state() == VERIFIED && !hit.snapshot().codes().isEmpty());
        check(hit.value().coverage.partial == 1 && hit.value().coverage.unconfigured == 10);
        var proof = compare(lib, frame(2,true), FULL_PROOF);
        var gap = compare(lib, OnlineFullSample.frame(false,false).toByteArray(), FULL);
        for (var v : List.of(proof, gap))
            check(v.snapshot().state() == NO_DECISION && v.value().risk == null && v.snapshot().rows().isEmpty());
        var profile = OnlineProfile.create();
        var input = FullIngress.online(frame(2,true), profile);
        var other = FullIngress.online(frame(2,true), profile);
        var wrongScan = compare(lib, frame(3,true), FULL);
        OnlineDecision decision;
        try (var audit = RiskAudit.open(true)) {
            decision = FullStrategy.online(input, FULL);
            check(audit.verify(input, FULL, decision, hit.value()).state() == VERIFIED);
            check(audit.verify(other, FULL, decision, hit.value()).state() == UNBOUND);
            check(audit.verify(input, FULL_PROOF, decision, hit.value()).state() == UNBOUND);
            check(audit.verify(input, FULL, decision, proof.value()).state() == UNBOUND);
            check(audit.verify(input, FULL, decision, wrongScan.value()).state() == UNBOUND);
        }
        try (var missing = RiskAudit.open(true)) {
            var unknown = missing.verify(input, FULL, decision, hit.value());
            check(unknown.state() == UNBOUND && unknown.rows().isEmpty());
        }
    }

    private static void concurrent() throws Exception {
        var ids = ConcurrentHashMap.<String>newKeySet();
        var calls = new AtomicInteger();
        var pool = Executors.newFixedThreadPool(4);
        try (var host = new OnlineEvaluation(OnlineProfile.create(), FULL, value -> {
            calls.incrementAndGet();
            check(ids.add(value.scanId));
        })) {
            var pending = new ArrayList<Future<?>>();
            var barrier = new CyclicBarrier(4);
            for (int i = 0; i < 16; i++) {
                int index = i;
                pending.add(pool.submit(() -> {
                    boolean hit = index % 2 != 0;
                    var done = host.inspect(frame(index,hit), true, () -> {
                        try { barrier.await(2, TimeUnit.SECONDS); }
                        catch (Exception failure) { throw new AssertionError(); }
                    });
                    check(done.value().scanId.startsWith(String.format("%02x",index)));
                    check(done.snapshot().state() == VERIFIED && done.snapshot().codes().isEmpty() != hit);
                    return null;
                }));
            }
            for (var result : pending) result.get();
            check(calls.get() == 16 && ids.size() == 16);
        } finally { pool.shutdownNow(); }
    }

    private static void failures() throws Exception {
        var calls = new AtomicInteger();
        var data = frame(5,true);
        try (var host = new OnlineEvaluation(OnlineProfile.create(), FULL, value -> {
            calls.incrementAndGet();
            throw new IllegalStateException("PRIVATE_MARKER");
        })) {
            try { host.inspect(data,true); throw new AssertionError(); }
            catch (IllegalStateException expected) { check(expected.getMessage().equals("Processing failed")); }
            check(calls.get() == 1);
        }
        var stopped = new CountDownLatch(1);
        try (var host = new OnlineEvaluation(OnlineProfile.create(), FULL, value -> calls.incrementAndGet())) {
            try {
                host.inspect(data,true, () -> {
                    try { new CountDownLatch(1).await(); }
                    catch (InterruptedException expected) { stopped.countDown(); }
                });
                throw new AssertionError();
            } catch (IllegalStateException expected) { check(expected.getMessage().equals("Processing failed")); }
            check(stopped.await(2, TimeUnit.SECONDS));
            check(host.inspect(frame(6,false),true).snapshot().state() == VERIFIED);
            check(calls.get() == 2);
        }
    }

    public static void main(String[] args) throws Exception {
        Path lib = Path.of(args[0]);
        branches();
        binding(lib);
        concurrent();
        failures();
        PostureControl.run(lib);
        System.out.println("PASS");
    }
}
