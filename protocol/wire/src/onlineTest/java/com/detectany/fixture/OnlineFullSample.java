package com.detectany.fixture;

import com.detectany.protocol.*;
import com.detectany.protocol.v1.*;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.platformtrial.FullPaths;
import com.detectany.protocol.platformtrial.GuardSample;
import com.detectany.protocol.platformtrial.Baseline;
import com.google.protobuf.ByteString;
import java.util.Arrays;

/** Structural v2 sample. No application or service relationships. */
public final class OnlineFullSample {
    private OnlineFullSample() {}

    public static CollectionEnvelope frame(boolean paths, boolean hit) {
        ByteString scan = ByteString.copyFrom(new byte[16]);
        CollectionEnvelope.Builder frame = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0)
            .setPlan(AndroidOnlineV2.VERSION).setPlatform(AndroidQuickV1.PLATFORM).setScanId(scan);
        for (PlanItem item : AndroidOnlineV2.ITEMS) {
            int id = item.getItemId();
            ObservationBlock.Builder block = ObservationBlock.newBuilder().setItemId(id)
                .setCollectorId(item.getCollectorId()).setCapabilityId(item.getCapabilityId())
                .setImplementationVersion(1).setSchemaId(item.getSchemaId()).setSchemaVersion(1);
            ItemCoverage.Builder coverage = ItemCoverage.newBuilder().setPlanned(1);
            ByteString data = null;
            if (id == 1 && paths) {
                byte[] states = new byte[33];
                Arrays.fill(states, (byte)2);
                if (hit) states[0] = 5;
                data = FullPaths.newBuilder().setVersion(1).setStates(ByteString.copyFrom(states)).build().toByteString();
            } else if (id == 100) {
                data = GuardSample.newBuilder().setVersion(1).setSignature(Baseline.BASELINE_NOT_CONFIGURED)
                    .setDex(Baseline.BASELINE_NOT_CONFIGURED)
                    .setTraced(com.detectany.protocol.platformtrial.Reading.READING_NO).build().toByteString();
            }
            if (data == null) {
                block.setStatus(ExecutionStatus.NOT_CONFIGURED).setReason(Reason.UNCONFIGURED);
                coverage.setProgress(Progress.NOT_STARTED).setAttempted(0).setResolved(0);
            } else {
                block.setStatus(ExecutionStatus.OK).setReason(Reason.NONE).setPayload(BoundSample.newBuilder()
                    .setScanId(scan).setItemId(id).setSample(data).build().toByteString());
                coverage.setProgress(Progress.FINISHED).setAttempted(1).setResolved(1);
            }
            frame.addBlocks(block.setCoverage(coverage));
        }
        return frame.build();
    }
}
