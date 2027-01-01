package com.detectany.protocol;

import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.runtimetrial.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.MessageLite;
import java.util.*;
import static com.detectany.protocol.Contract.Error.PLAN;
import static com.detectany.protocol.Contract.require;

/** Structural registration only. The host separately authorizes a tier and a policy. */
public final class AndroidOnlineV2 {
    private AndroidOnlineV2() {}
    public static final PlanRef VERSION = PlanRef.newBuilder().setPlanId(2).setPlanVersion(2)
        .setRegistryVersion(2).setConfigVersion(2601).build();

    // Deliberate allowlist. New offline sources cannot expand the transport surface.
    public static final List<Slot> SLOTS = Collections.unmodifiableList(Arrays.asList(
        Slot.PATHS, Slot.MOUNTS, Slot.PROPERTIES, Slot.ENDPOINTS, Slot.MEMORY, Slot.CODE,
        Slot.BEHAVIOR, Slot.INSTRUMENT, Slot.VIRTUAL, Slot.POSTURE, Slot.SCREEN, Slot.GUARD));
    public static final List<PlanItem> ITEMS;
    static {
        List<PlanItem> items = new ArrayList<>();
        for (Slot slot : SLOTS) items.add(slot.item);
        ITEMS = Collections.unmodifiableList(items);
    }

    /** Validate a single reader's bytes before adding them to a new envelope. */
    public static void validateSample(Slot slot, byte[] bytes) {
        decodeSample(slot, bytes);
    }

    static MessageLite decodeSample(Slot slot, byte[] bytes) {
        require(SLOTS.contains(slot), PLAN);
        MessageLite sample = slot == Slot.PROPERTIES ? Wire.fullProperties(bytes, true)
            : CollectionDecoder.fullSample(slot, bytes);
        check(sample);
        return sample;
    }

    static void check(MessageLite sample) {
        if (sample instanceof FullPaths) {
            require(((FullPaths) sample).getStates().size() == 33, PLAN);
        } else if (sample instanceof FullProperties) {
            FullProperties p = (FullProperties) sample;
            require(p.getPredicatesCount() == 5 && p.getPairsCount() == 6, PLAN);
        } else if (sample instanceof PostureSample) {
            PostureSample p = (PostureSample) sample;
            require(p.getSettingsUnavailable() && p.getServicesCount() == 0, PLAN);
        } else if (sample instanceof ScreenSample) {
            ScreenSample s = (ScreenSample) sample;
            require(s.getApps() == Apps.APPS_UNAVAILABLE && s.getServicesCount() == 0, PLAN);
        } else if (sample instanceof InstrumentSample) {
            InstrumentSample s = (InstrumentSample) sample;
            require(s.getTransport() == Transport.TRANSPORT_NONE && s.getQualityCount() == 6 &&
                (s.getQuality(5) == Quality.QUALITY_UNAVAILABLE || s.getQuality(5) == Quality.QUALITY_NOT_PLANNED), PLAN);
        }
    }
}
