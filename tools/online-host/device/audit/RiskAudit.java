package com.detectany.engine;

import java.util.*;

/** Only on the isolated test class path. No evidence or scan identifiers leave the worker. */
public final class RiskAudit implements AutoCloseable {
    private static final ThreadLocal<RiskAudit> ACTIVE = new ThreadLocal<>();
    private final List<Mark> marks = new ArrayList<>();
    private final IdentityHashMap<Evidence, Mark> middle = new IdentityHashMap<>();
    private boolean scored;

    public enum State { VERIFIED, NO_DECISION, UNBOUND }
    public record Roles(boolean reported, boolean baseWeighted, boolean contextOnly,
                        boolean deduplicated, boolean bonusMatched, boolean conclusiveParticipant) {}
    public record Row(int source, int code, String grade, CollectionResultV1.RiskCategory category,
                      String bonusRule, Roles roles) {}
    public record Snapshot(State state, Set<Integer> codes, List<Row> rows, Set<String> awarded) {}
    public record Completed(CollectionResultV1 value, Snapshot snapshot) {}

    static final class Mark {
        final Evidence evidence;
        final boolean contextOnly;
        boolean reported, weighted, duplicate, participant, triple;
        String rule;
        Mark(Evidence e, boolean excluded) {
            evidence = e;
            contextOnly = excluded;
        }
        Row row() {
            return new Row(evidence.source, evidence.code, evidence.grade,
                CollectionResultV1.RiskCategory.valueOf(evidence.category), rule,
                new Roles(reported, weighted, contextOnly, duplicate, rule != null, participant));
        }
    }

    private RiskAudit() {}
    public static RiskAudit open(boolean enabled) {
        if (!enabled) return null;
        if (ACTIVE.get() != null) throw new IllegalStateException("Nested audit");
        RiskAudit audit = new RiskAudit();
        ACTIVE.set(audit);
        return audit;
    }

    static RiskAudit begin() {
        RiskAudit audit = ACTIVE.get();
        if (audit != null) {
            if (audit.scored) throw new IllegalStateException("Repeated evaluation");
            audit.scored = true;
        }
        return audit;
    }

    Mark add(Evidence e, boolean excluded) {
        Mark mark = new Mark(e, excluded);
        marks.add(mark);
        return mark;
    }

    void remember(Mark m) { middle.put(m.evidence, m); }
    void pair(Mark m, Evidence other) { m.participant = middle.get(other).participant = true; }
    void triple() {
        for (Mark m : marks) if (m.triple) m.participant = true;
    }

    // Missing branch data invalidates attribution. Never fill unknown roles with false.
    private static Snapshot empty(State state) {
        return new Snapshot(state, Set.of(), List.of(), Set.of());
    }

    Snapshot checkRows(DecisionResult result) {
        if (!scored || marks.size() != result.evidence.size()) return empty(State.UNBOUND);
        Set<Integer> codes = new HashSet<>();
        Set<String> matched = new HashSet<>();
        List<Row> rows = new ArrayList<>();
        boolean participant = false;
        for (int i = 0; i < marks.size(); i++) {
            Mark m = marks.get(i);
            if (m.evidence != result.evidence.get(i)) return empty(State.UNBOUND);
            if (m.reported) codes.add(m.evidence.code);
            if (m.rule != null) matched.add(m.rule);
            participant |= m.participant;
            rows.add(m.row());
        }
        if (!matched.equals(result.bonuses.keySet()) || codes.size() != result.riskCodes.size()
                || !codes.containsAll(result.riskCodes) || !Objects.equals(result.conclusive, participant))
            return empty(State.UNBOUND);
        return new Snapshot(State.VERIFIED, Set.copyOf(codes), List.copyOf(rows), Set.copyOf(matched));
    }

    public Snapshot verify(OnlineFullFacts input, OnlineDecision.Policy policy,
                           OnlineDecision decision, CollectionResultV1 out) {
        DecisionResult result = decision.result;
        if (!decision.boundTo(input) || decision.policy != policy || !policy.version.equals(out.policyVersion)
                || out.plan.id != 2 || out.plan.version != 2 || out.plan.registryVersion != 2
                || out.plan.configVersion != 2601 || input.batch.profile.configuration != out.plan.configVersion
                || !HexFormat.of().formatHex(result.scanId()).equals(out.scanId)
                || !Arrays.equals(result.scanId(), decision.scanId())
                || !result.coverage.name().equals(out.decision.coverage)) return empty(State.UNBOUND);
        if (result.score == null) {
            return empty(out.risk == null && "NO_DECISION".equals(out.decision.status)
                    && marks.isEmpty() && result.evidence.isEmpty() && result.bonuses.isEmpty()
                    ? State.NO_DECISION : State.UNBOUND);
        }
        Snapshot trace = checkRows(result);
        Set<CollectionResultV1.RiskCategory> categories = new HashSet<>();
        for (Row row : trace.rows()) categories.add(row.category());
        if (out.risk == null || !"DECIDED".equals(out.decision.status)
                || result.score != out.risk.score || result.conclusive != out.risk.conclusive
                || !result.riskCodes.equals(out.risk.riskCodes)
                || categories.size() != out.risk.categories.size()
                || !categories.containsAll(out.risk.categories)) return empty(State.UNBOUND);
        return trace;
    }

    @Override public void close() {
        ACTIVE.remove();
        marks.clear();
        middle.clear();
    }
}
