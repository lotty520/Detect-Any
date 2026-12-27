package com.detectany.engine;

import com.detectany.protocol.v1.*;
import com.detectany.protocol.FactProjection;
import com.google.protobuf.ByteString;
import java.util.*;
import static com.detectany.engine.PilotPlan.*;
import static com.detectany.protocol.v1.Reading.*;

final class Samples {
    static final ByteString ID = ByteString.copyFrom(new byte[16]);
    static final PlanItem FILES = item(11, PATH, true), KEYS = item(12, TARGET, true),
        PAIRS = item(13, PAIR, true), START = item(14, BOOT, true);

    static PilotPlan plan(PlanItem... items) {
        SessionGrant g = SessionGrant.newBuilder().setPlan(VERSION).setScanId(ID).setSessionId(ID)
            .setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(1000)
            .setChallenge(ByteString.copyFrom(new byte[32])).addAllItems(Arrays.asList(items)).build();
        return new PilotPlan(ID, g, 10, Collections.emptySet());
    }

    static EvaluationRequest submit(PilotPlan plan, ObservationBlock... blocks) {
        CollectionEnvelope envelope = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0)
            .setScanId(plan.grant.getScanId()).setPlan(VERSION).setPlatform(PLATFORM)
            .addAllBlocks(Arrays.asList(blocks)).build();
        return EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(plan.request)
            .setSessionId(plan.grant.getSessionId()).setChallenge(plan.grant.getChallenge())
            .setEnvelope(envelope.toByteString()).build();
    }

    static AcceptedFacts accept(PilotPlan plan, ObservationBlock... blocks) {
        return Ingress.validate(submit(plan, blocks).toByteArray(), plan);
    }

    static ObservationBlock.Builder header(PlanItem item) {
        int n = planned(item.getCapabilityId());
        return ObservationBlock.newBuilder().setItemId(item.getItemId()).setCollectorId(item.getCollectorId())
            .setImplementationVersion(item.getImplementationVersion()).setCapabilityId(item.getCapabilityId())
            .setSchemaId(item.getSchemaId()).setSchemaVersion(item.getSchemaVersion())
            .setStatus(ExecutionStatus.OK).setReason(Reason.NONE)
            .setCoverage(ItemCoverage.newBuilder().setProgress(Progress.FINISHED).setPlanned(n)
                .setAttempted(n).setResolved(n));
    }

    static PathRow.Builder absent(int target) {
        return PathRow.newBuilder().setTargetId(target).setObservationId(target)
            .setDirect(ABSENT).setLibc(ABSENT).setJava(ABSENT)
            .setNativeDelta(Delta.MATCH).setJavaDelta(Delta.MATCH).setExistenceConfirmation(NOT_READ);
    }

    static ObservationBlock files(boolean mismatch, int inaccessible, int failed) {
        PathBatch.Builder batch = PathBatch.newBuilder();
        for (int i = 1; i <= 4; i++) {
            PathRow.Builder r = absent(i);
            if (i == 1 && mismatch) r.setNativeDelta(Delta.ERRNO_MISMATCH);
            if (i > 4 - inaccessible) r.setDirect(i > 4 - failed ? READ_FAILED : DENIED)
                .setJava(NOT_READ).setNativeDelta(Delta.NOT_COMPARABLE).setJavaDelta(Delta.NOT_OBSERVED);
            batch.addRows(r);
        }
        ObservationBlock.Builder b = header(FILES);
        b.setCoverage(b.getCoverage().toBuilder().setResolved(4 - inaccessible)
            .setPaths(PathCounts.newBuilder().setPresent(0).setAbsent(4 - inaccessible)
                .setInaccessible(inaccessible).setFailed(failed)));
        if (inaccessible == 4) return b.setStatus(failed == 0 ? ExecutionStatus.PERMISSION_DENIED : ExecutionStatus.FAILED)
            .setReason(failed == 0 ? Reason.ACCESS_DENIED : Reason.READ_FAILURE).build();
        if (inaccessible > 0) b.setStatus(ExecutionStatus.PARTIAL).setReason(Reason.RESTRICTED);
        return b.setPayload(FactProjection.paths(batch.getRowsList())).build();
    }

    static PropertyRow.Builder direct(int observation, int target, Phase phase, Reading state) {
        return PropertyRow.newBuilder().setObservationId(observation).setTargetId(target)
            .setSamplePhase(phase).setSource(Source.DIRECT).setState(state)
            .setCompleteness(state == PRESENT || state == EMPTY ? Completeness.FULL : Completeness.INAPPLICABLE);
    }

    static ObservationBlock boot(Reading second, BootState value) {
        PropertyBatch rows = PropertyBatch.newBuilder()
            .addRows(direct(1, 1, Phase.INITIAL, PRESENT).setBootState(BootState.GREEN))
            .addRows(direct(2, 1, Phase.DIRECT_RECHECK, second).setBootState(value)).build();
        ObservationBlock.Builder b = header(START).setPayload(FactProjection.properties(rows.getRowsList()));
        if (second == NO_VALUE) b.setStatus(ExecutionStatus.PARTIAL).setReason(Reason.RESTRICTED)
            .setCoverage(b.getCoverage().toBuilder().setResolved(0));
        return b.build();
    }

    static ObservationRef ref(PlanItem item, int id) {
        return ObservationRef.newBuilder().setScanId(ID).setItemId(item.getItemId()).setObservationId(id).build();
    }

    static PropertyRow.Builder derived(int id, int target, Phase phase) {
        return PropertyRow.newBuilder().setObservationId(id).setTargetId(target)
            .setSamplePhase(phase).setSource(Source.DERIVED).setState(PRESENT);
    }

    static PropertyRow predicate(int id, boolean hit) {
        int target = id == 1 ? 2 : 10;
        return derived(100 + id, target, Phase.PREDICATE).setPredicateId(id)
            .setPredicateResult(hit ? PredicateResult.SATISFIED : PredicateResult.UNSATISFIED)
            .addRelationRefs(ref(KEYS, target)).build();
    }

    static PropertyBatch keys(boolean tags) {
        PropertyBatch.Builder result = PropertyBatch.newBuilder();
        for (int i = 2; i <= 17; i++) {
            PropertyRow.Builder r = direct(i, i, Phase.INITIAL, PRESENT);
            if (i <= 5) r.setMatch(KeyMatch.EXACT);
            result.addRows(r);
        }
        return result.addRows(predicate(1, false)).addRows(predicate(2, tags)).build();
    }

    static PropertyBatch pairs() {
        PropertyBatch.Builder batch = PropertyBatch.newBuilder();
        for (int i = 1; i <= 6; i++) {
            batch.addRows(derived(i, i, Phase.PAIR_RELATION).setRelation(Relation.SAME)
                .addRelationRefs(ref(KEYS, 4 + 2*i)).addRelationRefs(ref(KEYS, 5 + 2*i)));
        }
        return batch.build();
    }

    static ObservationBlock properties(PlanItem item, PropertyBatch batch) {
        return header(item).setPayload(FactProjection.properties(batch.getRowsList())).build();
    }
}
