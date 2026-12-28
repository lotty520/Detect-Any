package com.detectany.engine;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** Temporary M5 listener only. One authorization binds a single HTTP request to a fixed slot. */
public final class AuditSession {
    private static final Map<String,Integer> tickets = new ConcurrentHashMap<>();
    private static final ThreadLocal<Integer> slot = new ThreadLocal<>();
    private static final String[] projected = new String[6];
    private static boolean duplicate;

    public static void prepare(byte[] first) throws IOException {
        for (int i = 0; i < projected.length; i++) {
            byte[] key = i == 0 ? first : System.in.readNBytes(64);
            if (key.length != 64 || tickets.put(new String(key, StandardCharsets.US_ASCII), i) != null)
                throw new IOException("Invalid batch");
        }
    }

    public static boolean authorize(String raw) {
        slot.remove();
        Integer index = tickets.remove(raw);
        if (index == null) return false;
        slot.set(index);
        return true;
    }

    public static synchronized void consumed(RiskAudit.Completed done) {
        int i = Objects.requireNonNull(slot.get());
        slot.remove();
        if (projected[i] != null) {
            duplicate = true;
            throw new IllegalStateException("Duplicate consumption");
        }
        var value = done.value();
        var risk = value.risk;
        int kind = risk == null ? 0 : risk.conclusive ? 1 : risk.riskCodes.isEmpty() ? 2 : 3;
        var states = List.of("COMPLETE","PARTIAL","RESTRICTED","UNAVAILABLE","UNCONFIGURED");
        var line = new StringBuilder().append(kind)
            .append(done.snapshot().state() == RiskAudit.State.UNBOUND ? '0' : '1');
        for (var item : value.items) line.append(states.indexOf(item.status));
        // No text from evidence, framework, rules, identifiers, scores or serialized results.
        for (var row : done.snapshot().rows()) {
            if (!Set.of("A","B","C").contains(row.grade())) throw new IllegalStateException();
            var r = row.roles();
            line.append(' ').append(row.code()).append(',').append(row.source()).append(',').append(row.grade());
            for (boolean b : new boolean[]{r.reported(),r.baseWeighted(),r.contextOnly(),r.deduplicated(),
                                          r.bonusMatched(),r.conclusiveParticipant()}) line.append(b ? '1' : '0');
        }
        projected[i] = line.toString();
    }

    public static synchronized void report() {
        if (duplicate) throw new IllegalStateException();
        for (String row : projected) System.out.println(row == null ? "-" : row);
        Arrays.fill(projected, null);
        tickets.clear();
        System.out.flush();
    }
}
