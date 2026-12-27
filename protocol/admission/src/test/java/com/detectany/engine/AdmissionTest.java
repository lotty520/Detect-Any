package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.io.*;
import java.util.*;
import org.junit.Test;
import static com.detectany.engine.AcceptedFacts.*;
import static com.detectany.engine.Samples.*;
import static org.junit.Assert.*;

public class AdmissionTest {
    @Test public void allReviewedCases() throws Exception {
        int cases = 0;
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                getClass().getResourceAsStream("/legacy-l1.status"), "US-ASCII"))) {
            String row;
            while ((row = in.readLine()) != null) {
                if (row.startsWith("#")) continue;
                String[] p = row.split(" ");
                replay(p, true);
                replay(p, false);
                cases++;
            }
        }
        assertEquals(22, cases);
    }

    private static void replay(String[] p, boolean required) {
        String name = p[0];
        boolean isBoot = p[11].equals("property.boot");
        PlanItem item = (isBoot ? START : FILES).toBuilder().setRequired(required).build();
        if (name.equals("unknown-type")) item = item.toBuilder().setSchemaVersion(9).build();
        PlanItem control = isBoot ? FILES : START;
        ObservationBlock good = isBoot ? files(false, 0, 0) : boot(Reading.PRESENT, BootState.GREEN);
        if (p[11].equals("-")) {
            PilotPlan only = plan(control);
            AcceptedFacts facts = name.equals("unplanned") ? accept(only, good, files(true, 0, 0)) : accept(only, good);
            assertEquals(1, facts.items.size());
            assertEquals(name.equals("unplanned"), facts.unplanned);
            assertEquals(facts.unplanned ? Coverage.INCOMPLETE : Coverage.COMPLETE, facts.coverage);
            assertEquals(0, facts.optionalGaps);
            return;
        }

        PilotPlan auth = plan(item, control);
        if (name.equals("approved-platform-limit")) auth = new PilotPlan(ID, auth.grant, 10, Collections.singleton(item.getItemId()));
        List<ObservationBlock> blocks = new ArrayList<>();
        blocks.add(good);
        switch (name) {
            case "missing": break;
            case "unknown-type": blocks.add(header(item).setPayload(ByteString.copyFromUtf8("unknown")).build()); break;
            case "duplicate": blocks.add(files(true, 0, 0)); blocks.add(files(false, 0, 0)); break;
            case "invalid": blocks.add(files(true, 0, 0).toBuilder().setCollectorId(99).build()); break;
            case "boot-fallback": blocks.add(boot(Reading.NO_VALUE, BootState.BOOT_UNKNOWN)); break;
            default:
                if (!p[6].equals("-")) {
                    String[] counts = p[6].split("/");
                    blocks.add(files(p[7].equals("STRONG"), Integer.parseInt(counts[2]), Integer.parseInt(counts[3])));
                } else {
                    ItemCoverage.Builder c = ItemCoverage.newBuilder().setPlanned(Integer.parseInt(p[3]))
                        .setProgress(Progress.valueOf(p[2]));
                    if (!p[4].equals("?")) c.setAttempted(Integer.parseInt(p[4])).setResolved(Integer.parseInt(p[5]));
                    ExecutionStatus status = ExecutionStatus.valueOf(p[1]);
                    Reason reason;
                    switch (status) {
                        case TIMEOUT: reason = Reason.DEADLINE; break;
                        case FAILED: reason = Reason.READ_FAILURE; break;
                        case UNSUPPORTED: reason = Reason.PLATFORM_LIMIT; break;
                        case NOT_CONFIGURED: reason = Reason.UNCONFIGURED; break;
                        default: throw new AssertionError(name);
                    }
                    blocks.add(header(item).setStatus(status).setReason(reason).setCoverage(c).build());
                }
        }
        AcceptedFacts facts = accept(auth, blocks.toArray(new ObservationBlock[0]));
        Item actual = facts.items.get(0);
        assertEquals(name, p[1], actual.status.name());
        assertEquals(name, required ? p[8] : "COMPLETE", facts.coverage.name());
        assertEquals(name, !required && p[9].equals("GAP") ? 1 : 0, facts.optionalGaps);
        assertEquals(name, p[10].equals("NONE"), actual.facts.isEmpty());
        if (p[7].equals("STRONG") || p[7].equals("NEGATIVE")) {
            assertEquals(name, p[7].equals("STRONG") ? Delta.ERRNO_MISMATCH_VALUE : Delta.MATCH_VALUE,
                actual.facts.get(0).values.get(Field.NATIVE_DELTA).intValue());
        }
        assertEquals(Status.OK, facts.items.get(1).status);
        if (p[2].equals("-")) assertNull(actual.counts);
        else {
            assertEquals(p[4].equals("?") ? null : Integer.valueOf(p[4]), actual.counts.attempted);
            assertEquals(p[5].equals("?") ? null : Integer.valueOf(p[5]), actual.counts.resolved);
            if (!p[6].equals("-")) assertEquals(p[6], actual.counts.present + "/" + actual.counts.absent +
                "/" + actual.counts.inaccessible + "/" + actual.counts.failed);
        }
    }

    @Test public void orderingAndImmutableResults() {
        PilotPlan auth = plan(PAIRS, KEYS, START, FILES);
        PropertyBatch initial = keys(false);
        List<PropertyRow> reverse = new ArrayList<>(initial.getRowsList());
        Collections.reverse(reverse);
        AcceptedFacts facts = accept(auth, files(true, 0, 0), properties(PAIRS, pairs()),
            boot(Reading.EMPTY, BootState.OTHER_BOOT), properties(KEYS, PropertyBatch.newBuilder().addAllRows(reverse).build()));
        assertEquals(Coverage.COMPLETE, facts.coverage);
        assertEquals(2, facts.items.get(1).facts.get(0).target);
        assertEquals(6, facts.items.get(0).facts.size());
        assertThrows(UnsupportedOperationException.class, () -> facts.items.get(0).facts.get(0).references.clear());
        assertThrows(UnsupportedOperationException.class, () -> facts.items.get(1).facts.get(0).values.clear());
    }

    @Test public void onlyOneAuthorizedSlotAndSource() {
        PilotPlan auth = plan(KEYS, PAIRS);
        PropertyBatch batch = keys(true);
        PropertyRow first = batch.getRows(0);
        for (PropertyRow bad : Arrays.asList(first.toBuilder().setObservationId(999).build(),
                first.toBuilder().setSamplePhase(Phase.DIRECT_RECHECK).build(),
                first.toBuilder().setTargetId(15).build(), first.toBuilder().setPredicateId(3).build())) {
            AcceptedFacts facts = accept(auth, properties(KEYS, batch.toBuilder().setRows(0, bad).build()),
                properties(PAIRS, pairs()));
            assertFalse(facts.hasEvidenceInput);
            assertEquals(Status.INVALID, facts.items.get(0).status);
            assertEquals(Status.INVALID, facts.items.get(1).status);
        }
        for (ObservationRef ref : Arrays.asList(ref(KEYS, 99), ref(KEYS, 7), ref(PAIRS, 1),
            ref(KEYS, 6).toBuilder().setScanId(ByteString.copyFromUtf8("other-scan-12345")).build())) {
            PropertyBatch pair = pairs();
            PropertyRow changed = pair.getRows(0).toBuilder().setRelationRefs(0, ref).build();
            AcceptedFacts facts = accept(auth, properties(KEYS, batch),
                properties(PAIRS, pair.toBuilder().setRows(0, changed).build()));
            assertEquals(Status.OK, facts.items.get(0).status);
            assertEquals(Status.INVALID, facts.items.get(1).status);
        }
    }

    @Test public void invalidPlansAndMissingInput() {
        assertThrows(Contract.Rejection.class, () -> plan());
        assertThrows(Contract.Rejection.class, () -> plan(FILES, FILES));
        assertThrows(Contract.Rejection.class, () -> plan(PAIRS));
        assertThrows(Contract.Rejection.class, () -> plan(FILES.toBuilder().setRequired(false).build()));
        assertThrows(Contract.Rejection.class, () -> plan(FILES.toBuilder().setSourceRole(99).build()));
        assertFalse(accept(plan(FILES)).hasEvidenceInput);
        assertFalse(accept(plan(FILES), files(false,4,4)).hasEvidenceInput);
        PilotPlan auth = plan(FILES);
        assertThrows(Contract.Rejection.class, () -> Ingress.validate(submit(auth, files(true, 0, 0))
            .toBuilder().setChallenge(ByteString.copyFromUtf8("another-challenge-00000000000000")).build().toByteArray(), auth));
    }
}
