package com.detectany.engine;

import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;

import static com.detectany.engine.AcceptedFacts.*;
import static com.detectany.engine.PilotPlan.*;
import static com.detectany.protocol.Contract.Error.MALFORMED;
import static com.detectany.protocol.Contract.require;
import static com.detectany.protocol.v1.Reading.*;

/** The pilot is a closed, numbered slot plan. No runtime type or predicate loading. */
final class Rows {
    private Rows() {}

    private static void check(boolean ok) { require(ok, MALFORMED); }
    private static boolean known(Reading state) { return state == PRESENT || state == ABSENT; }
    private static boolean channel(Reading state) {
        return known(state) || state == DENIED || state == READ_FAILED;
    }

    static List<Fact> paths(PathBatch batch, PathCounts expected) {
        Map<Integer, Fact> ordered = new TreeMap<>();
        int present = 0, absent = 0, inaccessible = 0, failed = 0;
        check(batch != null && batch.getRowsCount() == planned(PATH));
        for (PathRow r : batch.getRowsList()) {
            int id = r.getObservationId();
            check(id == r.getTargetId() && id <= planned(PATH) && !ordered.containsKey(id));
            Reading d = r.getDirect(), libc = r.getLibc(), java = r.getJava();
            check(channel(d) && (channel(libc) || (d == READ_FAILED && libc == NOT_READ)));
            check(r.hasKind() == (d == PRESENT) && r.hasExecutable() == (d == PRESENT));
            if (d == PRESENT) present++;
            else if (d == ABSENT) absent++;
            else {
                inaccessible++;
                if (d == READ_FAILED) failed++;
            }

            Delta delta = r.getNativeDelta();
            if (libc == NOT_READ) check(delta == Delta.NOT_OBSERVED);
            else if (!known(d) || !known(libc)) check(delta == Delta.NOT_COMPARABLE);
            else if (d != libc) check(delta == Delta.EXISTENCE_MISMATCH);
            else check(delta == Delta.MATCH || delta == (d == PRESENT ?
                Delta.STAT_FIELD_MISMATCH : Delta.ERRNO_MISMATCH));

            Reading confirm = r.getExistenceConfirmation();
            Delta j = r.getJavaDelta();
            if (known(d) && known(java) && java != d) {
                check(known(confirm) || confirm == INACCESSIBLE || confirm == READ_FAILED);
                check(j == (confirm == d ? Delta.EXISTENCE_MISMATCH : Delta.NOT_COMPARABLE));
            } else {
                check(confirm == NOT_READ);
                if (!known(d)) check(java == NOT_READ && j == Delta.NOT_OBSERVED);
                else if (!known(java)) check(channel(java) && j == Delta.NOT_COMPARABLE);
                else check(j == Delta.MATCH || (d == PRESENT && j == Delta.SIZE_MISMATCH));
            }
            EnumMap<Field, Integer> values = new EnumMap<>(Field.class);
            values.put(Field.DIRECT, d.getNumber());
            values.put(Field.LIBC, libc.getNumber());
            values.put(Field.JAVA, java.getNumber());
            values.put(Field.NATIVE_DELTA, delta.getNumber());
            values.put(Field.JAVA_DELTA, j.getNumber());
            values.put(Field.CONFIRMATION, confirm.getNumber());
            if (r.hasKind()) {
                values.put(Field.KIND, r.getKindValue());
                values.put(Field.EXECUTABLE, r.getExecutable() ? 1 : 0);
            }
            ordered.put(id, new Fact(id, id, values, Collections.emptyList()));
        }
        check(expected.getPresent() == present && expected.getAbsent() == absent
            && expected.getInaccessible() == inaccessible && expected.getFailed() == failed);
        return new ArrayList<>(ordered.values());
    }

    static List<Fact> properties(PropertyBatch batch, PlanItem item, ItemCoverage coverage,
                                 ByteString scan, Item initial) {
        check(batch != null);
        int cap = item.getCapabilityId();
        Map<Integer, PropertyRow> rows = new TreeMap<>();
        for (PropertyRow r : batch.getRowsList()) {
            check(rows.put(r.getObservationId(), r) == null);
            for (ObservationRef ref : r.getRelationRefsList()) check(scan.equals(ref.getScanId()));
            boolean condition = r.getSamplePhase() == Phase.PREDICATE;
            boolean relation = r.getSamplePhase() == Phase.PAIR_RELATION;
            boolean derived = condition || relation;
            check(r.getSource() == (derived ? Source.DERIVED : Source.DIRECT));
            check(r.hasCompleteness() != derived && r.hasPredicateId() == condition
                && r.hasPredicateResult() == condition && r.hasRelation() == relation);
            check(r.getRelationRefsCount() == (condition ? 1 : relation ? 2 : 0));
            check(r.hasFallbackReason() == (r.getSamplePhase() == Phase.PAIR_FALLBACK));
            check(r.hasBootState() == (cap == BOOT));
            check(r.hasMatch() == (cap == TARGET && !derived && r.getTargetId() <= 5));
            if (!derived) {
                check(r.getState() != INACCESSIBLE);
                if (r.getState() == PRESENT) check(r.getCompleteness() != Completeness.INAPPLICABLE);
                else check(r.getCompleteness() == (r.getState() == EMPTY ?
                    Completeness.FULL : Completeness.INAPPLICABLE));
            }
        }
        int resolved;
        if (cap == TARGET) resolved = targets(rows, item.getItemId());
        else if (cap == PAIR) resolved = pairs(rows, initial, item.getItemId());
        else resolved = boot(rows);
        check(resolved == coverage.getResolved());
        List<Fact> facts = new ArrayList<>();
        for (PropertyRow r : rows.values()) facts.add(normalize(r));
        return facts;
    }

    private static PropertyRow slot(Map<Integer, PropertyRow> rows, int id, int target, Phase phase) {
        PropertyRow r = rows.get(id);
        check(r != null && r.getTargetId() == target && r.getSamplePhase() == phase);
        return r;
    }

    private static boolean hasValue(PropertyRow r) {
        return r.getState() == PRESENT || r.getState() == EMPTY;
    }

    private static boolean resolved(PropertyRow r) {
        return r.getState() == ABSENT || (hasValue(r) && r.getCompleteness() == Completeness.FULL);
    }

    private static void reference(ObservationRef ref, int item, int observation) {
        check(ref.getItemId() == item && ref.getObservationId() == observation);
    }

    private static int targets(Map<Integer, PropertyRow> rows, int item) {
        int valid = 0, conditions = 0;
        for (int id = 2; id <= 17; id++) {
            PropertyRow r = slot(rows, id, id, Phase.INITIAL);
            if (resolved(r)) valid++;
            if (id <= 5) {
                check(r.getMatch() == (hasValue(r) ? KeyMatch.EXACT :
                    r.getState() == ABSENT ? KeyMatch.NO_MATCH : KeyMatch.MATCH_UNKNOWN));
            }
            if ((id == 2 || id == 10) && hasValue(r) && resolved(r)) {
                int predicate = id == 2 ? 1 : 2;
                PropertyRow p = slot(rows, 100 + predicate, id, Phase.PREDICATE);
                check(p.getPredicateId() == predicate && p.getState() == PRESENT);
                reference(p.getRelationRefs(0), item, id);
                check(p.getPredicateResult() == PredicateResult.UNSATISFIED ||
                    (r.getState() == PRESENT && p.getPredicateResult() == PredicateResult.SATISFIED));
                conditions++;
            }
        }
        check(valid > 0 && rows.size() == 16 + conditions);
        return valid;
    }

    private static int boot(Map<Integer, PropertyRow> rows) {
        check(rows.size() == 2);
        PropertyRow first = slot(rows, 1, 1, Phase.INITIAL);
        PropertyRow second = slot(rows, 2, 1, Phase.DIRECT_RECHECK);
        for (PropertyRow r : rows.values()) {
            if (!resolved(r) || !hasValue(r)) check(r.getBootState() == BootState.BOOT_UNKNOWN);
            else check(r.getBootState() == BootState.OTHER_BOOT ||
                (r.getState() == PRESENT && r.getBootState() == BootState.GREEN));
        }
        check(resolved(first) || resolved(second));
        return resolved(first) && resolved(second) ? 1 : 0;
    }

    private static int pairs(Map<Integer, PropertyRow> rows, Item initial, int item) {
        check(initial != null && !initial.facts.isEmpty());
        Map<Integer, Fact> sources = new HashMap<>();
        for (Fact f : initial.facts) sources.put(f.observation, f);
        int valid = 0, fallbackCount = 0;
        for (int i = 1; i <= 6; i++) {
            PropertyRow pair = slot(rows, i, i, Phase.PAIR_RELATION);
            boolean comparable = true;
            for (int side = 0; side < 2; side++) {
                int target = 6 + 2 * (i - 1) + side;
                Fact source = sources.get(target);
                check(source != null);
                Reading state = Reading.forNumber(source.values.get(Field.STATE));
                ObservationRef ref = pair.getRelationRefs(side);
                if (state == PRESENT || state == EMPTY) {
                    reference(ref, initial.id, target);
                    comparable &= state == PRESENT && source.values.get(Field.COMPLETENESS) == Completeness.FULL_VALUE;
                } else {
                    check(state != NOT_READ);
                    PropertyRow fallback = slot(rows, 100 + target, target, Phase.PAIR_FALLBACK);
                    reference(ref, item, fallback.getObservationId());
                    check(fallback.getFallbackReason() == FallbackReason.MISSING_INITIAL);
                    comparable &= fallback.getState() == PRESENT && resolved(fallback);
                    fallbackCount++;
                }
            }
            check(pair.getState() == (comparable ? PRESENT : NO_VALUE));
            check(comparable == (pair.getRelation() != Relation.INCOMPARABLE));
            if (comparable) valid++;
        }
        check(valid > 0 && rows.size() == 6 + fallbackCount);
        return valid;
    }

    private static Fact normalize(PropertyRow r) {
        EnumMap<Field, Integer> v = new EnumMap<>(Field.class);
        v.put(Field.SOURCE, r.getSourceValue());
        v.put(Field.STATE, r.getStateValue());
        v.put(Field.SAMPLE_PHASE, r.getSamplePhaseValue());
        if (r.hasMatch()) v.put(Field.MATCH, r.getMatchValue());
        if (r.hasPredicateResult()) v.put(Field.PREDICATE_RESULT, r.getPredicateResultValue());
        if (r.hasRelation()) v.put(Field.RELATION, r.getRelationValue());
        if (r.hasBootState()) v.put(Field.BOOT_STATE, r.getBootStateValue());
        if (r.hasPredicateId()) v.put(Field.PREDICATE_ID, r.getPredicateId());
        if (r.hasCompleteness()) v.put(Field.COMPLETENESS, r.getCompletenessValue());
        if (r.hasFallbackReason()) v.put(Field.FALLBACK_REASON, r.getFallbackReasonValue());
        List<Long> refs = new ArrayList<>();
        for (ObservationRef ref : r.getRelationRefsList()) {
            refs.add(((long) ref.getItemId() << 32) | ref.getObservationId());
        }
        return new Fact(r.getObservationId(), r.getTargetId(), v, refs);
    }
}
