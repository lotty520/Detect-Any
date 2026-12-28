package com.detectany.protocol;

import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.mounttrial.MountLayout;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.platformtrial.PostureSample;
import com.detectany.protocol.v1.*;
import com.google.protobuf.MessageLite;
import java.util.*;
import static com.detectany.protocol.Contract.*;
import static com.detectany.protocol.Contract.Error.*;

/** Strict standalone v1 decoding. Structural validity is neither authorization nor evidence of truth. */
public final class CollectionDecoder {
    private CollectionDecoder() {}
    private static final Limits ONLINE = new Limits(16384, 16384, 6144, 4096, 8, 4096, 65536, 0, 0, 128);
    private static final int[] QUICK_COUNTS = {4, 16, 6, 1};

    public static final class Decoded {
        public final CollectionEnvelope envelope;
        /** Only payload-bearing blocks have an entry, indexed by plan item ID. */
        public final Map<Integer, MessageLite> samples;

        private Decoded(CollectionEnvelope envelope, Map<Integer, MessageLite> samples) {
            this.envelope = envelope;
            this.samples = Collections.unmodifiableMap(samples);
        }
    }

    /** The full configuration comes from the receiving application, never from the frame. */
    public static Decoded decode(byte[] raw, int fullConfiguration) {
        return decode(raw, fullConfiguration, null);
    }

    /** Closed Android L1 registry. Do not accept extensions or fall back to pilot decoding. */
    public static Decoded onlineQuick(byte[] raw) {
        return decode(raw, 0, AndroidQuickV1.VERSION);
    }

    /** Structural L2 checks only. The older full plan is never accepted here. */
    public static Decoded onlineFull(byte[] raw) {
        return decode(raw, 0, AndroidOnlineV2.VERSION);
    }

    /** Explicitly opt in to the local plan. Neither the legacy nor online decoders accept it. */
    public static Decoded localFull(byte[] raw) {
        return decode(raw, 0, AndroidLocalV3.VERSION);
    }

    private static Decoded decode(byte[] raw, int fullConfiguration, PlanRef approved) {
        boolean local = AndroidLocalV3.VERSION.equals(approved);
        boolean online = approved != null && !local;
        Preflight budget = new Preflight(online ? ONLINE : Limits.PILOT);
        CollectionEnvelope envelope = budget.frame("CollectionEnvelope", raw, false, CollectionEnvelope.parser());
        version(envelope.getMajor(), envelope.getMinor());
        require(envelope.getPlatform().equals(AndroidQuickV1.PLATFORM), PLAN);
        boolean quick = envelope.getPlan().equals(AndroidQuickV1.VERSION);
        if (approved != null) require(approved.equals(envelope.getPlan()) && envelope.getMinor() == MINOR, PLAN);
        else require(quick || envelope.getPlan().equals(AndroidFullV1.plan(fullConfiguration)), PLAN);
        List<PlanItem> items = quick ? AndroidQuickV1.ITEMS : online ? AndroidOnlineV2.ITEMS
            : local ? AndroidLocalV3.ITEMS : AndroidFullV1.ITEMS;
        Map<Integer, ObservationBlock> blocks = budget.items(2, ObservationBlock.parser());
        require(blocks.size() == items.size(), PLAN);
        CollectionEnvelope.Builder ordered = envelope.toBuilder();
        Map<Integer, MessageLite> samples = new LinkedHashMap<>();
        Slot[] slots = quick || online ? null : Slot.values();
        for (int i = 0; i < items.size(); i++) {
            PlanItem item = items.get(i);
            ObservationBlock block = blocks.get(item.getItemId());
            require(block != null && item.getCollectorId() == block.getCollectorId()
                && item.getCapabilityId() == block.getCapabilityId()
                && item.getImplementationVersion() == block.getImplementationVersion()
                && item.getSchemaId() == block.getSchemaId()
                && item.getSchemaVersion() == block.getSchemaVersion(), PLAN);
            Semantics.block(block);
            if (online && quick) {
                ItemCoverage coverage = block.getCoverage();
                require(coverage.getPlanned() == QUICK_COUNTS[i] && (!coverage.hasPaths() || i == 0)
                    && (i != 0 || coverage.getProgress() != Progress.FINISHED || coverage.hasPaths()), PLAN);
            } else if (online || local && (!block.hasPayload() || slots[i] != Slot.PROPERTIES)) {
                require(block.getCoverage().getPlanned() == 1 && !block.getCoverage().hasPaths()
                    && (!block.hasPayload() || block.getStatus() == ExecutionStatus.OK), PLAN);
            }
            ordered.addBlocks(block);
            if (!block.hasPayload()) continue;
            byte[] payload = block.getPayload().toByteArray();
            MessageLite sample;
            if (!quick) {
                budget.reserveFullPayload(payload.length);
                BoundSample body = Wire.boundSample(payload);
                require(body.getScanId().equals(envelope.getScanId()) && body.getItemId() == item.getItemId(), BINDING);
                Slot slot = online ? AndroidOnlineV2.SLOTS.get(i) : slots[i];
                byte[] bytes = body.getSample().toByteArray();
                if (local && slot == Slot.PROPERTIES) {
                    sample = AndroidLocalV3.properties(bytes);
                    FullAvailability a = FullAvailability.of(sample);
                    require(block.getStatus() == a.status && block.getCoverage().equals(AndroidLocalV3.coverage(a))
                        && block.getReason() == (a.status == ExecutionStatus.OK ? Reason.NONE : Reason.RESTRICTED), MALFORMED);
                } else {
                    sample = online ? AndroidOnlineV2.decodeSample(slot, bytes) : fullSample(slot, bytes);
                }
                int count = sample instanceof MountLayout ? ((MountLayout) sample).getOverlaysCount()
                    : sample instanceof PostureSample ? ((PostureSample) sample).getServicesCount() : 0;
                AndroidFullV1.checkGroups(slot, body, count);
            } else if (item.getSchemaId() == 1) {
                PathBatch batch = budget.nested("PathBatch", payload, 3, PathBatch.parser());
                require(batch.getRowsCount() > 0, MALFORMED);
                sample = batch;
            } else {
                PropertyBatch batch = budget.nested("PropertyBatch", payload, 3, PropertyBatch.parser());
                require(batch.getRowsCount() > 0, MALFORMED);
                for (PropertyRow row : batch.getRowsList())
                    for (ObservationRef ref : row.getRelationRefsList())
                        require(ref.getScanId().equals(envelope.getScanId()) && blocks.containsKey(ref.getItemId()), BINDING);
                sample = batch;
            }
            samples.put(item.getItemId(), sample);
        }
        if (approved != null) require(!samples.isEmpty(), MALFORMED);
        return new Decoded(ordered.build(), samples);
    }

    public static MessageLite fullSample(Slot slot, byte[] bytes) {
        switch (slot) {
            case PATHS: return Wire.fullPaths(bytes);
            case MOUNTS: return Wire.mountLayout(bytes);
            case PROPERTIES: return Wire.fullProperties(bytes);
            case ENDPOINTS: return Wire.endpointTrial(bytes);
            case APPS: return Wire.appTrial(bytes);
            case MEMORY: return Wire.memoryTrial(bytes);
            case CODE: return Wire.integrityTrial(bytes);
            case BEHAVIOR: return Wire.behaviorTrial(bytes);
            case INSTRUMENT: return Wire.instrumentTrial(bytes);
            case VIRTUAL: return Wire.virtualTrial(bytes);
            case POSTURE: return Wire.postureTrial(bytes);
            case SCREEN: return Wire.screenTrial(bytes);
            case GUARD: return Wire.guardTrial(bytes);
            default: throw new Contract.Rejection(PLAN);
        }
    }
}
