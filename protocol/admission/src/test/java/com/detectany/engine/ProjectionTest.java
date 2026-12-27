package com.detectany.engine;

import com.detectany.protocol.FactProjection;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import java.io.*;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.engine.AcceptedFacts.*;
import static com.detectany.engine.Samples.*;
import static com.detectany.protocol.v1.Reading.*;

/** ENG-FR-004. Compare admitted values, not serialized protobuf equality. */
public class ProjectionTest {
    private enum Omit { NOTHING, ERRNO, CONDITION, RECHECK, FAILURE_COUNT }

    private static List<Object> key(AcceptedFacts input, Omit omit) {
        List<Object> result = new ArrayList<>();
        Collections.addAll(result, input.planVersion, input.configVersion, input.registryVersion,
            input.evaluatedAtMs, input.coverage, input.optionalGaps, input.unplanned);
        for (Item it : input.items) {
            assertNotEquals(Status.INVALID, it.status);
            Counts c = it.counts;
            Collections.addAll(result, it.id, it.capability, it.sourceRole, it.required, it.status, it.reason,
                it.progress, c.planned, c.attempted, c.resolved, c.present, c.absent, c.inaccessible);
            if (omit != Omit.FAILURE_COUNT) result.add(c.failed);
            for (Fact f : it.facts) {
                Map<Field, Integer> values = new EnumMap<>(f.values);
                if (omit == Omit.ERRNO && values.get(Field.NATIVE_DELTA) != null &&
                    values.get(Field.NATIVE_DELTA) == Delta.ERRNO_MISMATCH_VALUE) {
                    values.put(Field.NATIVE_DELTA, Delta.MATCH_VALUE);
                }
                if (omit == Omit.CONDITION) values.remove(Field.PREDICATE_RESULT);
                if (omit == Omit.RECHECK && Objects.equals(values.get(Field.SAMPLE_PHASE), Phase.DIRECT_RECHECK_VALUE)) {
                    continue;
                }
                Collections.addAll(result, f.observation, f.target, values, f.references);
            }
        }
        return result;
    }

    private static final class Oracle {
        final Map<Omit, Map<List<Object>, String>> groups = new EnumMap<>(Omit.class);
        final Set<Omit> collisions = EnumSet.noneOf(Omit.class);
        void record(AcceptedFacts facts, String oldResult) {
            for (Omit omit : Omit.values()) {
                Map<List<Object>, String> table = groups.computeIfAbsent(omit, k -> new HashMap<>());
                String prior = table.putIfAbsent(key(facts, omit), oldResult);
                if (prior != null && !prior.equals(oldResult)) collisions.add(omit);
            }
        }
    }

    private static List<String> slots(String prefix) throws IOException {
        List<String> slots = new ArrayList<>();
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                ProjectionTest.class.getResourceAsStream("/legacy-l1.scope"), "US-ASCII"))) {
            String row;
            while ((row = in.readLine()) != null) {
                if (row.startsWith(prefix + " ")) slots.addAll(Arrays.asList(row.substring(prefix.length()+1).split(" ")));
            }
        }
        assertFalse(slots.isEmpty());
        return slots;
    }

    // Minimal signature inputs. Omitted keys are explicit absences, not fabricated normal values.
    private static PropertyBatch initial(boolean residue, boolean tags) {
        PropertyBatch.Builder b = PropertyBatch.newBuilder();
        for (int i = 2; i <= 17; i++) {
            boolean present = residue ? i == 3 : i == 10 || i == 11;
            PropertyRow.Builder row = direct(i, i, Phase.INITIAL, present ? PRESENT : ABSENT);
            if (i <= 5) row.setMatch(present ? KeyMatch.EXACT : KeyMatch.NO_MATCH);
            b.addRows(row);
        }
        if (!residue) b.addRows(predicate(2, tags));
        return b.build();
    }

    @Test public void v26GoldenInputsDetectEachLossOfMeaning() throws Exception {
        Map<String,String> golden = new HashMap<>();
        for (String slot : slots("compare")) {
            String[] parts = slot.split("=");
            golden.put(parts[0], parts[1]);
        }
        Oracle oracle = new Oracle();
        for (boolean mismatch : new boolean[]{true,false}) {
            String pathKey = mismatch ? "paths-different-errno" : "paths-same-errno";
            AcceptedFacts f = accept(plan(FILES), files(mismatch,0,0));
            oracle.record(f, golden.remove(pathKey));
            if (!mismatch) oracle.record(f, "0");
            oracle.record(accept(plan(KEYS), properties(KEYS, initial(false, mismatch))),
                golden.remove(mismatch ? "tags-test" : "tags-release"));
        }
        for (String value : Arrays.asList("green","orange","empty","null")) {
            Reading state = value.equals("null") ? NO_VALUE : value.equals("empty") ? EMPTY : PRESENT;
            BootState bootState = state == NO_VALUE ? BootState.BOOT_UNKNOWN :
                value.equals("green") ? BootState.GREEN : BootState.OTHER_BOOT;
            oracle.record(accept(plan(KEYS, START), properties(KEYS, initial(true,false)), boot(state,bootState)),
                golden.remove("boot-" + value));
        }
        for (String failed : golden.remove("blocked-failures").split(",")) {
            AcceptedFacts f = accept(plan(FILES), files(false,4,Integer.parseInt(failed)));
            assertFalse(f.hasEvidenceInput);
            oracle.record(f, "BLOCKED/" + failed);
        }
        assertTrue(golden.isEmpty());
        assertEquals(EnumSet.of(Omit.ERRNO, Omit.CONDITION, Omit.RECHECK, Omit.FAILURE_COUNT), oracle.collisions);
    }

    @Test public void eachPathChannelSurvivesProjection() throws Exception {
        List<String> targets = slots("C1.target");
        Set<String> branches = new HashSet<>();
        for (int target = 1; target <= targets.size(); target++) {
            for (String name : slots("C1.branch")) {
                ObservationBlock block;
                int failed = 0, denied = 0;
                boolean present = false;
                PathRow.Builder r = absent(target);
                switch (name) {
                    case "all-denied": case "all-failed": case "mixed-blocked":
                        failed = name.equals("all-denied") ? 0 : name.equals("all-failed") ? 4 : 1;
                        block = files(false,4,failed);
                        assertEquals(Integer.valueOf(failed), accept(plan(FILES),block).items.get(0).counts.failed);
                        branches.add(name);
                        continue;
                    case "denied": case "failed": case "thrown": case "java-skipped": case "partial":
                        failed = name.equals("failed") || name.equals("thrown") ? 1 : 0;
                        denied = 1;
                        r.setDirect(failed == 0 ? DENIED : READ_FAILED).setJava(NOT_READ)
                            .setNativeDelta(Delta.NOT_COMPARABLE).setJavaDelta(Delta.NOT_OBSERVED);
                        if (name.equals("thrown")) r.setLibc(NOT_READ).setNativeDelta(Delta.NOT_OBSERVED);
                        break;
                    case "native-errno": r.setNativeDelta(Delta.ERRNO_MISMATCH); break;
                    case "native-existence": r.setLibc(PRESENT).setNativeDelta(Delta.EXISTENCE_MISMATCH); break;
                    case "absent": case "all-resolved": break;
                    default:
                        present = true;
                        r.setDirect(PRESENT).setLibc(PRESENT).setJava(PRESENT)
                            .setKind(FileKind.REGULAR).setExecutable(false);
                        switch (name) {
                            case "native-fields": r.setNativeDelta(Delta.STAT_FIELD_MISMATCH); break;
                            case "native-incomparable": r.setLibc(DENIED).setNativeDelta(Delta.NOT_COMPARABLE); break;
                            case "java-size": r.setJavaDelta(Delta.SIZE_MISMATCH); break;
                            case "java-confirmed": r.setJava(ABSENT).setExistenceConfirmation(PRESENT)
                                .setJavaDelta(Delta.EXISTENCE_MISMATCH); break;
                            case "java-unstable": r.setJava(ABSENT).setExistenceConfirmation(ABSENT)
                                .setJavaDelta(Delta.NOT_COMPARABLE); break;
                            case "java-denied": r.setJava(DENIED).setJavaDelta(Delta.NOT_COMPARABLE); break;
                            case "native-match": case "java-match": case "present": break;
                            default: throw new AssertionError(name);
                        }
                }
                List<PathRow> rows = new ArrayList<>();
                for (int id = 1; id <= targets.size(); id++) rows.add(id == target ? r.build() : absent(id).build());
                ObservationBlock base = files(false, denied, failed);
                ItemCoverage c = base.getCoverage();
                int count = present ? 1 : 0;
                block = base.toBuilder().setPayload(FactProjection.paths(rows))
                    .setCoverage(c.toBuilder().setPaths(c.getPaths().toBuilder().setPresent(count)
                        .setAbsent(4 - count - denied))).build();
                Fact f = accept(plan(FILES), block).items.get(0).facts.get(target-1);
                assertEquals(r.getDirectValue(), f.values.get(Field.DIRECT).intValue());
                assertEquals(r.getNativeDeltaValue(), f.values.get(Field.NATIVE_DELTA).intValue());
                assertEquals(r.getJavaDeltaValue(), f.values.get(Field.JAVA_DELTA).intValue());
                assertEquals(r.getExistenceConfirmationValue(), f.values.get(Field.CONFIRMATION).intValue());
                assertEquals(present, f.values.containsKey(Field.EXECUTABLE));
                branches.add(name);
            }
        }
        assertEquals(new HashSet<>(slots("C1.branch")), branches);
    }

    @Test public void sixPairsUseOnlyTheirActualReadings() throws Exception {
        List<String> pairIds = slots("C3.pair");
        assertEquals(6, pairIds.size());
        Set<String> seen = new HashSet<>();
        PilotPlan auth = plan(KEYS, PAIRS);
        for (int i = 0; i < pairIds.size(); i++) {
            for (String branch : Arrays.asList("same", "different", "fallback-left", "fallback-right",
                    "fallback-both", "empty-side", "unavailable-side", "truncated")) {
                PropertyBatch.Builder input = keys(false).toBuilder();
                PropertyBatch.Builder output = pairs().toBuilder();
                PropertyRow.Builder pair = output.getRows(i).toBuilder();
                int supplemental = 0;
                boolean incomparable = branch.endsWith("-side") || branch.equals("truncated");
                for (int side = 0; side < 2; side++) {
                    int target = 6 + i * 2 + side;
                    boolean fallback = branch.equals("fallback-both") ||
                        branch.equals(side == 0 ? "fallback-left" : "fallback-right") ||
                        (side == 0 && branch.equals("unavailable-side"));
                    if (fallback || (side == 0 && incomparable)) {
                        Reading first = fallback ? ABSENT : branch.equals("truncated") ? PRESENT : EMPTY;
                        PropertyRow.Builder read = direct(target, target, Phase.INITIAL, first);
                        if (branch.equals("truncated")) read.setCompleteness(Completeness.TRUNCATED);
                        input.setRows(target - 2, read);
                        // Only an intact first tags read may have an independent condition.
                        if (target == 10) {
                            input.removeRows(17);
                            if (first == EMPTY) input.addRows(predicate(2, false));
                        }
                    }
                    if (fallback) {
                        supplemental++;
                        Reading state = branch.equals("unavailable-side") ? NO_VALUE : PRESENT;
                        output.addRows(direct(100 + target, target, Phase.PAIR_FALLBACK, state)
                            .setFallbackReason(FallbackReason.MISSING_INITIAL));
                        pair.setRelationRefs(side, ref(PAIRS, 100 + target));
                    }
                }
                if (incomparable) pair.setState(NO_VALUE).setRelation(Relation.INCOMPARABLE);
                else if (!branch.equals("same")) pair.setRelation(Relation.DIFFERENT);
                output.setRows(i, pair);
                ObservationBlock source = properties(KEYS, input.build());
                ObservationBlock result = properties(PAIRS, output.build());
                if (branch.equals("truncated")) source = partial(source, 15);
                if (incomparable) result = partial(result, 5);
                AcceptedFacts facts = accept(auth, result, source);
                Item accepted = facts.items.get(1);
                assertEquals(branch, incomparable ? Status.PARTIAL : Status.OK, accepted.status);
                assertEquals(6 + supplemental, accepted.facts.size());
                Fact relation = accepted.facts.get(i);
                assertEquals(pair.getRelationValue(), relation.values.get(Field.RELATION).intValue());
                for (int side = 0; side < 2; side++) {
                    ObservationRef ref = pair.getRelationRefs(side);
                    assertEquals(((long)ref.getItemId() << 32) | ref.getObservationId(),
                        relation.references.get(side).longValue());
                }
                seen.add(branch);
            }
        }
        List<String> branches = slots("C3.branch");
        for (String branch : Arrays.asList("exact-hit", "missing", "empty", "contains-hit", "contains-miss")) {
            for (int target = 2; target <= 5; target++) {
                if (branch.startsWith("contains-") && target != 2) continue;
                PropertyBatch.Builder input = keys(false).toBuilder();
                Reading state = branch.equals("missing") ? ABSENT : branch.equals("empty") ? EMPTY : PRESENT;
                input.setRows(target - 2, direct(target, target, Phase.INITIAL, state)
                    .setMatch(state == ABSENT ? KeyMatch.NO_MATCH : KeyMatch.EXACT));
                if (target == 2) {
                    if (state == ABSENT) input.removeRows(16);
                    else input.setRows(16, predicate(1, branch.equals("contains-hit")));
                }
                Item item = accept(plan(KEYS), properties(KEYS, input.build())).items.get(0);
                assertEquals(Status.OK, item.status);
                assertEquals(state.getNumber(), item.facts.get(target-2).values.get(Field.STATE).intValue());
                seen.add(branch);
            }
        }
        for (boolean hasResidue : new boolean[]{true, false}) {
            for (String name : Arrays.asList("green", "other", "null", "empty")) {
                Reading state = name.equals("null") ? NO_VALUE : name.equals("empty") ? EMPTY : PRESENT;
                BootState value = name.equals("green") ? BootState.GREEN :
                    state == NO_VALUE ? BootState.BOOT_UNKNOWN : BootState.OTHER_BOOT;
                AcceptedFacts input = accept(plan(KEYS, START), properties(KEYS, initial(hasResidue, false)), boot(state, value));
                assertEquals(hasResidue ? PRESENT_VALUE : ABSENT_VALUE,
                    input.items.get(0).facts.get(1).values.get(Field.STATE).intValue());
                assertEquals(value.getNumber(), input.items.get(1).facts.get(1).values.get(Field.BOOT_STATE).intValue());
                seen.add("boot-" + name);
                seen.add(hasResidue ? "residue-present" : "residue-absent");
            }
        }
        for (boolean test : new boolean[]{true, false}) {
            Item item = accept(plan(KEYS), properties(KEYS, initial(false, test))).items.get(0);
            assertEquals(test ? PredicateResult.SATISFIED_VALUE : PredicateResult.UNSATISFIED_VALUE,
                item.facts.get(16).values.get(Field.PREDICATE_RESULT).intValue());
            seen.add(test ? "tags-test" : "tags-release");
        }
        assertTrue(seen.containsAll(branches));
    }

    private static ObservationBlock partial(ObservationBlock input, int resolved) {
        return input.toBuilder().setStatus(ExecutionStatus.PARTIAL).setReason(Reason.RESTRICTED)
            .setCoverage(input.getCoverage().toBuilder().setResolved(resolved)).build();
    }

    @Test public void projectionMatchesGeneratedBatchesAndEnforcesLimits() {
        PathRow file = absent(1).setKind(FileKind.REGULAR).setExecutable(false).build();
        List<PathRow> files = Collections.nCopies(64, file);
        assertEquals(PathBatch.newBuilder().addAllRows(files).build().toByteString(), FactProjection.paths(files));
        assertThrows(com.detectany.protocol.Contract.Rejection.class,
            () -> FactProjection.paths(Collections.nCopies(65, file)));
        PropertyRow two = predicate(1, true).toBuilder().addRelationRefs(ref(KEYS, Integer.MAX_VALUE))
            .setMatch(KeyMatch.EXACT).setRelation(Relation.SAME).setBootState(BootState.GREEN)
            .setCompleteness(Completeness.FULL).setFallbackReason(FallbackReason.MISSING_INITIAL).build();
        List<PropertyRow> rows = Arrays.asList(two, predicate(2, false), two);
        assertEquals(PropertyBatch.newBuilder().addAllRows(rows).build().toByteString(), FactProjection.properties(rows));
        assertThrows(com.detectany.protocol.Contract.Rejection.class,
            () -> FactProjection.properties(Collections.nCopies(64, two)));
        assertThrows(com.detectany.protocol.Contract.Rejection.class,
            () -> FactProjection.properties(Collections.singletonList(two.toBuilder().addRelationRefs(ref(KEYS, 1)).build())));
    }

    @Test public void unknownDataCannotLeakThroughProjection() throws Exception {
        String marker = "private-fixture-marker";
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        CodedOutputStream out = CodedOutputStream.newInstance(bytes);
        out.writeString(1001, marker);
        out.flush();
        ByteString unknown = ByteString.copyFrom(bytes.toByteArray());
        ObservationRef source = ref(KEYS,2);
        ObservationRef contaminated = ObservationRef.parseFrom(source.toByteString().concat(unknown));
        PropertyRow original = predicate(1, true);
        PropertyRow dirty = PropertyRow.parseFrom(original.toBuilder().setRelationRefs(0, contaminated)
            .build().toByteString().concat(unknown));
        assertTrue(dirty.toByteString().toStringUtf8().contains(marker));
        assertEquals(PropertyBatch.newBuilder().addRows(original).build(),
            PropertyBatch.parseFrom(FactProjection.properties(Collections.singletonList(dirty))));
        PathRow file = absent(1).build();
        PathRow dirtyFile = PathRow.parseFrom(file.toByteString().concat(unknown));
        assertEquals(PathBatch.newBuilder().addRows(file).build(),
            PathBatch.parseFrom(FactProjection.paths(Collections.singletonList(dirtyFile))));
    }
}
