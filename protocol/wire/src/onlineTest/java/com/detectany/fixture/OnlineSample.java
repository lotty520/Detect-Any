package com.detectany.fixture;

import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;

/** No device reads, grants, network or secrets. */
public final class OnlineSample {
    private OnlineSample() {}
    private static final ByteString SCAN = ByteString.copyFrom(new byte[16]);
    private static final int[] TOTAL = {4, 16, 6, 1};

    private static ObservationRef ref(int id) {
        return ObservationRef.newBuilder().setItemId(12).setScanId(SCAN).setObservationId(id).build();
    }

    public static CollectionEnvelope frame(boolean hit) {
        PathBatch.Builder paths = PathBatch.newBuilder();
        for (int i = 1; i <= 4; i++) {
            Reading state = hit && i == 1 ? Reading.PRESENT : Reading.ABSENT;
            PathRow.Builder row = PathRow.newBuilder().setObservationId(i).setTargetId(i)
                .setDirect(state).setLibc(state).setJava(state).setNativeDelta(Delta.MATCH)
                .setJavaDelta(Delta.MATCH).setExistenceConfirmation(Reading.NOT_READ);
            if (state == Reading.PRESENT) row.setKind(FileKind.REGULAR).setExecutable(true);
            paths.addRows(row);
        }
        PropertyBatch.Builder keys = PropertyBatch.newBuilder(), pairs = PropertyBatch.newBuilder(),
            boot = PropertyBatch.newBuilder();
        for (int i = 2; i <= 17; i++) {
            PropertyRow.Builder row = PropertyRow.newBuilder().setObservationId(i).setTargetId(i)
                .setSource(Source.DIRECT).setSamplePhase(Phase.INITIAL);
            if (i <= 5) row.setState(Reading.ABSENT).setCompleteness(Completeness.INAPPLICABLE).setMatch(KeyMatch.NO_MATCH);
            else row.setState(Reading.PRESENT).setCompleteness(Completeness.FULL);
            keys.addRows(row);
        }
        keys.addRows(PropertyRow.newBuilder().setObservationId(102).setTargetId(10)
            .setSource(Source.DERIVED).setState(Reading.PRESENT).setSamplePhase(Phase.PREDICATE)
            .setPredicateId(2).setPredicateResult(PredicateResult.UNSATISFIED).addRelationRefs(ref(10)));
        for (int i = 1; i <= 6; i++) pairs.addRows(PropertyRow.newBuilder()
            .setObservationId(i).setTargetId(i).setSource(Source.DERIVED).setState(Reading.PRESENT)
            .setSamplePhase(Phase.PAIR_RELATION).setRelation(Relation.SAME)
            .addRelationRefs(ref(4 + 2*i)).addRelationRefs(ref(5 + 2*i)));
        for (int i = 1; i <= 2; i++) boot.addRows(PropertyRow.newBuilder().setObservationId(i).setTargetId(1)
            .setSource(Source.DIRECT).setState(Reading.PRESENT).setCompleteness(Completeness.FULL)
            .setSamplePhase(i == 1 ? Phase.INITIAL : Phase.DIRECT_RECHECK).setBootState(BootState.OTHER_BOOT));
        ByteString[] payload = {paths.build().toByteString(), keys.build().toByteString(),
            pairs.build().toByteString(), boot.build().toByteString()};
        CollectionEnvelope.Builder frame = CollectionEnvelope.newBuilder().setScanId(SCAN).setMajor(1).setMinor(0)
            .setPlatform(AndroidQuickV1.PLATFORM).setPlan(AndroidQuickV1.VERSION);
        for (int i = 0; i < TOTAL.length; i++) {
            PlanItem item = AndroidQuickV1.ITEMS.get(i);
            ItemCoverage.Builder counts = ItemCoverage.newBuilder().setProgress(Progress.FINISHED)
                .setPlanned(TOTAL[i]).setAttempted(TOTAL[i]).setResolved(TOTAL[i]);
            if (i == 0) counts.setPaths(PathCounts.newBuilder().setPresent(hit ? 1 : 0).setAbsent(hit ? 3 : 4)
                .setInaccessible(0).setFailed(0));
            frame.addBlocks(ObservationBlock.newBuilder().setItemId(item.getItemId()).setCollectorId(item.getCollectorId())
                .setImplementationVersion(1).setCapabilityId(item.getCapabilityId()).setSchemaId(item.getSchemaId())
                .setSchemaVersion(1).setStatus(ExecutionStatus.OK).setReason(Reason.NONE)
                .setCoverage(counts).setPayload(payload[i]));
        }
        return frame.build();
    }

    public static CollectionEnvelope gap(CollectionEnvelope frame, int index) {
        return frame.toBuilder().setBlocks(index, frame.getBlocks(index).toBuilder().clearPayload()
            .setStatus(ExecutionStatus.NOT_CONFIGURED).setReason(Reason.UNCONFIGURED)
            .setCoverage(ItemCoverage.newBuilder().setPlanned(TOTAL[index]).setAttempted(0).setResolved(0)
                .setProgress(Progress.NOT_STARTED))).build();
    }
}
