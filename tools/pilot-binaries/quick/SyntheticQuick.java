package com.detectany.demo;

import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;

/** Synthetic L1 inputs for the offline and TLS consumers. */
final class SyntheticQuick {
    static EvaluationRequest partialQuick(ByteString key, SessionGrant grant) {
        // A local synthetic C1 sample only. The missing property groups must remain visible.
        var rows = PathBatch.newBuilder();
        for (int i = 1; i <= 4; i++) {
            rows.addRows(PathRow.newBuilder().setObservationId(i).setTargetId(i)
                .setDirect(Reading.ABSENT).setLibc(Reading.ABSENT).setJava(Reading.ABSENT)
                .setNativeDelta(Delta.MATCH).setJavaDelta(Delta.MATCH).setExistenceConfirmation(Reading.NOT_READ));
        }
        var block = ObservationBlock.newBuilder().setItemId(11).setCapabilityId(1).setCollectorId(1)
            .setSchemaId(1).setSchemaVersion(1).setImplementationVersion(1)
            .setStatus(ExecutionStatus.OK).setReason(Reason.NONE).setPayload(rows.build().toByteString())
            .setCoverage(ItemCoverage.newBuilder().setPlanned(4).setAttempted(4).setResolved(4)
                .setProgress(Progress.FINISHED).setPaths(PathCounts.newBuilder().setAbsent(4)
                    .setPresent(0).setInaccessible(0).setFailed(0)));
        var frame = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0).setScanId(grant.getScanId())
            .setPlan(grant.getPlan()).setPlatform(AndroidQuickV1.PLATFORM).addBlocks(block).build();
        return EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(key)
            .setSessionId(grant.getSessionId()).setChallenge(grant.getChallenge())
            .setEnvelope(frame.toByteString()).build();
    }
}
