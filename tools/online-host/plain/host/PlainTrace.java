package com.detectany.engine;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;

/** Serial test listener. A consumed callback stays visible even if its HTTP response is lost. */
public final class PlainTrace {
    private static final Map<InetSocketAddress,Long> handshakes = new ConcurrentHashMap<>();
    private static final ThreadLocal<PlainTrace> bound = new ThreadLocal<>();
    private static PlainTrace pending;
    private byte[] credential;
    private final CountDownLatch encoded = new CountDownLatch(1);
    private volatile int calls;
    private int kind;
    private boolean verified;
    private final int[] resolved = new int[12];
    private final int[] statuses = new int[12];
    private String evidence;
    private byte[] responseHash;
    public int size;
    public long tls, start, decoded, admitted, strategy, format, observing, callback, encoding;

    public static synchronized void arm(byte[] secret) {
        if (pending != null || secret.length != 64) throw new IllegalStateException();
        pending = new PlainTrace();
        pending.credential = secret;
    }

    public static synchronized boolean authorize(String key) {
        bound.remove();
        if (pending == null || pending.credential == null ||
            !MessageDigest.isEqual(pending.credential, key.getBytes(StandardCharsets.US_ASCII))) return false;
        Arrays.fill(pending.credential, (byte)0);
        pending.credential = null;
        bound.set(pending);
        return true;
    }

    public static void handshake(InetSocketAddress key) {
        handshakes.put(key, System.nanoTime());
    }

    public static void headers(InetSocketAddress key) {
        current().tls = System.nanoTime() - Objects.requireNonNull(handshakes.remove(key));
    }

    public static PlainTrace current() {
        var trace = bound.get();
        return trace == null ? new PlainTrace() : trace;
    }
    public static boolean active() { return bound.get() != null; }

    public static void consumed(CollectionResultV1 value) {
        var trace = Objects.requireNonNull(bound.get());
        if (++trace.calls != 1 || value.items.size() != 12 ||
            !"android-l2-v26-r4".equals(value.policyVersion) || value.plan.configVersion != 2601)
            throw new IllegalStateException();
        var ids = new int[]{1,2,3,4,6,7,8,9,10,11,12,100};
        var states = List.of("COMPLETE","PARTIAL","RESTRICTED","UNAVAILABLE","UNCONFIGURED");
        for (int i=0; i<12; i++) {
            var item = value.items.get(i);
            if (item.itemId != ids[i] || item.observations.size() > 1) throw new IllegalStateException();
            trace.statuses[i] = states.indexOf(item.status);
            trace.resolved[i] = item.observations.isEmpty() ? 0 : item.observations.get(0).value;
        }
        var risk = value.risk;
        trace.kind = risk == null ? 0 : risk.conclusive ? 1 : risk.riskCodes.isEmpty() ? 2 : 3;
    }

    public void observe(RiskAudit.Snapshot snapshot) {
        if (snapshot == null) return;
        long begin = System.nanoTime();
        verified = snapshot.state() != RiskAudit.State.UNBOUND;
        var rows = new StringJoiner(" ");
        for (var row : snapshot.rows()) {
            var r = row.roles();
            var flags = new StringBuilder();
            for (boolean flag : new boolean[]{r.reported(),r.baseWeighted(),r.contextOnly(),
                    r.deduplicated(),r.bonusMatched(),r.conclusiveParticipant()}) flags.append(flag ? '1':'0');
            rows.add(row.code()+","+row.source()+","+row.grade()+flags);
        }
        evidence = rows.toString();
        observing += System.nanoTime() - begin;
    }

    public static void encoded(long begin, byte[] response) {
        var trace = Objects.requireNonNull(bound.get());
        trace.encoding = System.nanoTime() - begin;
        try {
            trace.responseHash = MessageDigest.getInstance("SHA-256").digest(response);
        } catch (java.security.NoSuchAlgorithmException error) {
            throw new IllegalStateException();
        }
        trace.encoded.countDown();
        bound.remove();
    }

    public static void write(DataOutputStream out) throws Exception {
        PlainTrace trace;
        synchronized (PlainTrace.class) {
            trace = Objects.requireNonNull(pending);
            pending = null;
        }
        if (!trace.encoded.await(2, TimeUnit.SECONDS)) {
            // Never report an ambiguous late result as a confirmed negative.
            out.writeByte(trace.calls == 1 ? 2 : 0);
            return;
        }
        if (trace.calls != 1 || trace.evidence == null) throw new IllegalStateException();
        out.writeByte(1);
        out.writeByte(trace.kind);
        out.writeBoolean(trace.verified);
        out.writeInt(trace.size);
        for (int count : trace.resolved) out.writeByte(count);
        for (int state : trace.statuses) out.writeByte(state);
        for (long delta : new long[]{trace.tls,trace.decoded-trace.start,trace.admitted-trace.decoded,
                trace.strategy,trace.format,trace.callback,trace.encoding,trace.observing}) {
            if (delta < 0) throw new IllegalStateException();
            out.writeLong(delta);
        }
        out.write(trace.responseHash);
        out.writeUTF(trace.evidence);
    }
}
