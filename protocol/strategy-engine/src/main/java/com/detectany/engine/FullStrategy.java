package com.detectany.engine;

import com.detectany.engine.FullBatch.Source;
import java.util.*;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;
import static com.detectany.engine.AcceptedFacts.Coverage;
import static com.detectany.engine.FullFacts.*;

/**
 * One offline Android L2 evaluation. Only the trusted test host supplies admitted snapshots
 * and local equivalence groups. No generic client evidence or score input.
 */
public final class FullStrategy {
    public static final class Assessment {
        public final DecisionResult decision;
        public final int complete, limited, incomplete;

        private Assessment(DecisionResult decision, int complete, int limited, int incomplete) {
            this.decision = decision;
            this.complete = complete;
            this.limited = limited;
            this.incomplete = incomplete;
        }
    }

    /** Only validated snapshots enter this path. A gap cannot create an otherwise missing score. */
    public static Assessment evaluate(FullBatch batch) {
        FullStrategy s = new FullStrategy(batch.scanId(), 26, 4);
        for (Map.Entry<Source, FullBatch.Item> entry : batch.items.entrySet()) {
            FullBatch.Item item = entry.getValue();
            Object v = item.facts;
            switch (entry.getKey()) {
                case PATHS: s.paths((Paths)v); break;
                case MOUNTS:
                    s.mounts((MountLayoutFacts)v, new MountStrategy(batch.profile.registration, batch.profile.framework),
                        i -> item.groups.get(i - 1), i -> item.shared.get(i - 1));
                    break;
                case PROPERTIES: s.properties((FullFacts.Properties)v); break;
                case ENDPOINTS: s.endpoints(EndpointStrategy.evaluate((EndpointFacts)v)); break;
                case APPS: s.apps(AppStrategy.evaluate((AppFacts)v)); break;
                case MEMORY: s.memory((MemoryFacts)v); break;
                case CODE: s.integrity((RuntimeFacts.Integrity)v); break;
                case BEHAVIOR: s.behavior((RuntimeFacts.Behavior)v); break;
                case INSTRUMENT: s.instrument((RuntimeFacts.Instrument)v); break;
                case VIRTUAL: s.virtual((PlatformFacts.Virtual)v); break;
                case POSTURE:
                    s.posture((PlatformFacts.Posture)v, i -> item.groups.get(i - 1), i -> item.domains.get(i - 1));
                    break;
                case SCREEN: s.screen((PlatformFacts.Screen)v); break;
                case GUARD: s.guard((PlatformFacts.Guard)v); break;
                default: throw new IllegalStateException("Unknown source");
            }
        }
        return s.finish(batch.unplanned);
    }

    private static final class Part {
        final Source source;
        final Coverage coverage;
        final List<Evidence> rows = new ArrayList<>();
        final Set<Evidence> context = new HashSet<>();
        Part(Source source, Coverage coverage) {
            this.source = source;
            this.coverage = coverage;
        }
        void add(String id, String grade, String category, String framework) {
            add(id, grade, category, framework, false, false);
        }
        void add(String id, String grade, String category, String framework, boolean shared, boolean related) {
            long ref = ((long)source.key << 32) | (rows.size() + 1L);
            Evidence row = new Evidence(source.key, id, grade, category, shared ? "ksu" : framework,
                AndroidRules.code(id, category), Collections.singletonList(ref), shared);
            rows.add(row);
            if (related) context.add(row);
        }
    }

    private final EnumMap<Source, Part> parts = new EnumMap<>(Source.class);
    private final byte[] scan;
    private boolean closed;

    public FullStrategy(byte[] scan, long database, long rules) {
        if (scan.length != 16 || database != 26 || rules != 4) throw new IllegalArgumentException("Snapshot");
        this.scan = scan.clone();
    }

    private void accept(Part part) {
        if (closed || parts.containsKey(part.source)) {
            closed = true;
            throw new IllegalStateException("Duplicate or closed round");
        }
        parts.put(part.source, part);
    }

    private static Coverage coverage(String status) {
        switch (status) {
            case "OK": return Coverage.COMPLETE;
            case "DEGRADED": return Coverage.LIMITED;
            case "BLOCKED": return Coverage.INCOMPLETE;
            default: throw new IllegalArgumentException("Status");
        }
    }

    public void paths(Paths facts) {
        int resolved = 0;
        for (int state : facts.states) if ((state & 7) >= 2) resolved++;
        Part p = new Part(Source.PATHS, resolved == 0 ? Coverage.INCOMPLETE :
            resolved == facts.states.size() ? Coverage.COMPLETE : Coverage.LIMITED);
        for (int i = 0; i < facts.states.size(); i++) {
            Target t = facts.targets.get(i);
            int row = facts.states.get(i);
            int kind = row & 7;
            if (kind < 2 || t.kind == Kind.APP_PATH) continue;
            if ((row & 8) != 0) p.add("triple.svc_libc." + t.id, "A", "HOOK", null);
            if ((row & 16) != 0) p.add("triple.java_native." + t.id, "B", "HOOK", null);
            if (kind == 2 || (t.kind == Kind.MODULE && kind != 3) ||
                (t.kind == Kind.EXECUTABLE && kind != 4)) continue;
            p.add(t.id, t.grade, t.category, t.framework);
        }
        accept(p);
    }

    public void mounts(MountLayoutFacts facts, MountStrategy strategy, IntUnaryOperator groups, IntPredicate shared) {
        List<MountStrategy.Match> matches = strategy.evaluateLayout(facts);
        MountFacts.View view = facts.round.sample.view;
        boolean complete = view == MountFacts.View.COMPLETE || view == MountFacts.View.OVER_LIMIT;
        boolean readable = facts.round.certificates == MountRoundFacts.Certificates.CA_COMPLETE;
        // Partial parsing does not certify a complete view, even when registration succeeded.
        Part p = new Part(Source.MOUNTS, complete && readable ? Coverage.COMPLETE :
            !complete && !readable && matches.isEmpty() ? Coverage.INCOMPLETE : Coverage.LIMITED);
        for (MountStrategy.Match m : matches) {
            if (m.overlaySlot == 0) p.add(m.id, m.grade, m.category, m.framework);
            else p.add(m.id + "." + group(groups, m.overlaySlot), m.grade, m.category, m.framework,
                m.framework == null && shared.test(m.overlaySlot), false);
        }
        accept(p);
    }

    private static int group(IntUnaryOperator groups, int slot) {
        int group = groups.applyAsInt(slot);
        if (group < 1 || group > slot) throw new IllegalArgumentException("Local group");
        return group;
    }

    private static final String[] PAIRS = {"fingerprint", "incremental", "tags", "model", "device", "brand"};

    public void properties(FullFacts.Properties facts) {
        Part p = new Part(Source.PROPERTIES, Coverage.COMPLETE);
        for (int i = 0; i < facts.targets.size(); i++) {
            Target t = facts.targets.get(i);
            if (facts.predicates.get(i)) p.add(t.id, t.grade, t.category, t.framework);
        }
        for (int i = 0; i < PAIRS.length; i++) {
            if (facts.pairs.get(i) == 2) p.add("prop.build_pair." + PAIRS[i], "C", "ATTESTATION_SPOOF", "pif");
        }
        if (facts.boot == 1 && facts.residue) p.add("prop.verified_boot_lie", "A", "ANTI_DETECT_PRESENT", null);
        if (facts.debug) p.add("prop.debuggable", "C", "ROOT_USERSPACE", null);
        if (facts.testKeys) p.add("prop.test_keys", "C", "ROOT_USERSPACE", null);
        for (int area : facts.areas) p.add("prop.area_anomaly." + (area >>> 2), "B", "ANTI_DETECT_PRESENT", null);
        accept(p);
    }

    public void endpoints(EndpointStrategy.Result result) {
        Part p = new Part(Source.ENDPOINTS, result.reason == EndpointStrategy.Reason.NONE ?
            Coverage.COMPLETE : Coverage.LIMITED);
        for (EndpointStrategy.Match match : result.matches) {
            EndpointFacts.Target t = match.target;
            p.add(t.id, t.grade, t.category, t.framework);
        }
        accept(p);
    }

    public void apps(AppStrategy.Result result) {
        // Installation-only evidence belongs to a separate local view, never to risk or its trace.
        accept(new Part(Source.APPS, result.state == AppFacts.State.FAILED ? Coverage.INCOMPLETE : Coverage.COMPLETE));
    }

    public void memory(MemoryFacts facts) {
        MemoryStrategy.Result result = MemoryStrategy.evaluate(facts);
        Part p = new Part(Source.MEMORY, coverage(result.status.name()));
        for (MemoryStrategy.Match m : result.matches) p.add(m.id, m.grade, m.category, m.framework);
        accept(p);
    }

    public void integrity(RuntimeFacts.Integrity facts) { runtime(Source.CODE, RuntimeStrategy.integrity(facts)); }
    public void behavior(RuntimeFacts.Behavior facts) { runtime(Source.BEHAVIOR, RuntimeStrategy.behavior(facts)); }
    public void instrument(RuntimeFacts.Instrument facts) { runtime(Source.INSTRUMENT, RuntimeStrategy.instrument(facts)); }

    private void runtime(Source source, RuntimeStrategy.Result result) {
        Part p = new Part(source, coverage(result.status.name()));
        for (RuntimeStrategy.Match m : result.matches) {
            String id = m.slot > 0 && source != Source.BEHAVIOR ? m.id + "." + m.slot : m.id;
            p.add(id, m.grade, m.category, m.framework, false, m.sameMappingAs != 0);
        }
        accept(p);
    }

    public void virtual(PlatformFacts.Virtual facts) {
        platform(Source.VIRTUAL, PlatformStrategy.virtual(facts));
    }

    public void posture(PlatformFacts.Posture facts, IntUnaryOperator packages, IntUnaryOperator domains) {
        PlatformStrategy.Result result = PlatformStrategy.posture(facts);
        Part p = new Part(Source.POSTURE, coverage(result.status.name()));
        for (PlatformStrategy.Match m : result.matches) {
            if (m.slot == 0) p.add(m.id, m.grade, m.category, m.framework);
            else p.add(m.id + "." + group(packages, m.slot), m.grade, m.category,
                m.id.equals("automation.known") ? "service." + group(domains, m.slot) : null);
        }
        accept(p);
    }

    public void screen(PlatformFacts.Screen facts) { platform(Source.SCREEN, PlatformStrategy.screen(facts)); }
    public void guard(PlatformFacts.Guard facts) { platform(Source.GUARD, PlatformStrategy.guard(facts)); }

    private void platform(Source source, PlatformStrategy.Result result) {
        Part p = new Part(source, coverage(result.status.name()));
        for (PlatformStrategy.Match m : result.matches) {
            if (!m.id.equals("screenshare.remote_desktop")) p.add(m.id, m.grade, m.category, m.framework);
        }
        accept(p);
    }

    public DecisionResult finish() { return finish(false).decision; }

    private Assessment finish(boolean unplanned) {
        if (closed) throw new IllegalStateException("Closed round");
        closed = true;
        Coverage coverage = unplanned ? Coverage.INCOMPLETE : Coverage.COMPLETE;
        int complete = 0, limited = 0, incomplete = 0;
        boolean usable = false;
        List<Evidence> rows = new ArrayList<>();
        Set<Evidence> context = new HashSet<>();
        for (Source source : Source.values()) {
            Part part = parts.get(source);
            if (part == null || part.coverage == Coverage.INCOMPLETE) incomplete++;
            else if (part.coverage == Coverage.LIMITED) limited++;
            else complete++;
            if (part == null) {
                coverage = Coverage.INCOMPLETE;
                continue;
            }
            if (part.coverage.compareTo(coverage) > 0) coverage = part.coverage;
            usable |= !part.rows.isEmpty() || (source != Source.GUARD && source != Source.APPS &&
                part.coverage != Coverage.INCOMPLETE);
            rows.addAll(part.rows);
            context.addAll(part.context);
        }
        parts.clear();
        return new Assessment(Scoring.full(scan, coverage, usable, rows, context), complete, limited, incomplete);
    }
}
