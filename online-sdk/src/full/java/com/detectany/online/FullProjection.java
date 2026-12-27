package com.detectany.online;

import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.AndroidOnlineV2;
import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.CollectionDecoder;
import com.detectany.protocol.FullAvailability;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.EnumMap;
import static com.detectany.protocol.Contract.Error.*;
import static com.detectany.protocol.Contract.require;

/** Shared single-use L2 join. Accept only this round's samples, never a pilot frame. */
final class FullProjection {
    private final ByteString scan;
    private final EnumMap<Slot, ObservationBlock> blocks = new EnumMap<>(Slot.class);
    private boolean closed;

    FullProjection(ByteString scan) {
        require(scan.size() == 16, BINDING);
        this.scan = scan;
    }

    synchronized void add(Slot slot, BoundSample sample) {
        record(slot, sample.getScanId(), ExecutionStatus.OK, sample);
    }

    synchronized void gap(Slot slot, ByteString round, ExecutionStatus status) {
        record(slot, round, status, null);
    }

    private void record(Slot slot, ByteString round, ExecutionStatus status, BoundSample sample) {
        if (closed) throw new IllegalStateException("Closed round");
        closed = true;
        try {
            require(scan.equals(round), BINDING);
            require(AndroidOnlineV2.SLOTS.contains(slot) && !blocks.containsKey(slot), PLAN);
            PlanItem p = slot.item;
            ObservationBlock.Builder block = ObservationBlock.newBuilder().setItemId(p.getItemId())
                .setCollectorId(p.getCollectorId()).setCapabilityId(p.getCapabilityId())
                .setSchemaId(p.getSchemaId()).setSchemaVersion(p.getSchemaVersion())
                .setImplementationVersion(p.getImplementationVersion()).setStatus(status);
            boolean missing = status == ExecutionStatus.NOT_CONFIGURED;
            if (sample != null) {
                require(sample.getItemId() == p.getItemId(), BINDING);
                require(sample.getSerializedSize() <= 2048, LIMIT);
                require(sample.getDomainsCount() == 0 && (slot == Slot.MOUNTS ||
                    (sample.getGroupsCount() == 0 && sample.getSharedCount() == 0)), PLAN);
                AndroidOnlineV2.validateSample(slot, sample.getSample().toByteArray());
                block.setReason(Reason.NONE).setPayload(sample.toByteString());
            } else {
                require(missing || status == ExecutionStatus.PERMISSION_DENIED || status == ExecutionStatus.FAILED, PLAN);
                block.setReason(missing ? Reason.UNCONFIGURED :
                    status == ExecutionStatus.PERMISSION_DENIED ? Reason.ACCESS_DENIED : Reason.READ_FAILURE);
            }
            blocks.put(slot, block.setCoverage(ItemCoverage.newBuilder().setPlanned(1)
                .setAttempted(missing ? 0 : 1).setResolved(sample == null ? 0 : 1)
                .setProgress(missing ? Progress.NOT_STARTED : Progress.FINISHED)).build());
            closed = false;
        } finally {
            if (closed) blocks.clear();
        }
    }

    synchronized byte[] finish() {
        if (closed) throw new IllegalStateException("Closed round");
        closed = true;
        try {
            require(blocks.size() == AndroidOnlineV2.ITEMS.size(), PLAN);
            CollectionEnvelope.Builder frame = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0)
                .setScanId(scan).setPlatform(AndroidQuickV1.PLATFORM).setPlan(AndroidOnlineV2.VERSION);
            for (Slot slot : AndroidOnlineV2.SLOTS) frame.addBlocks(blocks.get(slot));
            byte[] bytes = frame.build().toByteArray();
            for (var sample : CollectionDecoder.onlineFull(bytes).samples.values()) {
                if (FullAvailability.of(sample).resolved > 0) return bytes;
            }
            throw new IllegalStateException("No usable readings");
        } finally {
            blocks.clear();
        }
    }
}
