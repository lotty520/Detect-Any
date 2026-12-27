package com.detectany.engine;

import com.detectany.protocol.Wire;
import com.detectany.protocol.runtimetrial.BehaviorSample;
import com.detectany.protocol.runtimetrial.ImportSlot;
import com.detectany.protocol.runtimetrial.InstrumentSample;
import com.detectany.protocol.runtimetrial.IntegritySample;
import java.util.ArrayList;
import java.util.List;
import static com.detectany.engine.RuntimeFacts.*;
import static com.detectany.protocol.Contract.require;
import static com.detectany.protocol.Contract.Error.MALFORMED;

public final class RuntimeAdmission {
    private RuntimeAdmission() {}

    private static <T extends Enum<T>> T value(Class<T> type, Enum<?> item) {
        String name = item.name();
        return Enum.valueOf(type, name.substring(name.indexOf('_') + 1));
    }

    private static <T extends Enum<T>> List<T> values(Class<T> type, List<? extends Enum<?>> items) {
        List<T> out = new ArrayList<>(items.size());
        for (Enum<?> item : items) out.add(value(type, item));
        return out;
    }

    public static Integrity integrity(byte[] bytes) {
        IntegritySample sample = Wire.integrityTrial(bytes);
        CodeState state = value(CodeState.class, sample.getState());
        boolean located = state == CodeState.LOCATED;
        require(sample.getEntriesCount() == (located ? 5 : 0), MALFORMED);
        require(located || !sample.getRelocations(), MALFORMED);
        require(sample.getRelocations() || sample.getSlotsCount() == 0, MALFORMED);
        List<Slot> slots = new ArrayList<>();
        for (ImportSlot slot : sample.getSlotsList()) {
            slots.add(new Slot(slot.getSymbol(), value(Target.class, slot.getTarget())));
        }
        return new Integrity(state, values(Entry.class, sample.getEntriesList()), sample.getRelocations(), slots);
    }

    public static Behavior behavior(byte[] bytes) {
        BehaviorSample sample = Wire.behaviorTrial(bytes);
        Abi abi = value(Abi.class, sample.getAbi());
        Channel channel = value(Channel.class, sample.getChannel());
        Reply reply = value(Reply.class, sample.getReply());
        Legacy legacy = value(Legacy.class, sample.getLegacy());
        Bridge bridge = value(Bridge.class, sample.getBridge());
        require(channel != Channel.NO_RESULT || sample.getDescriptorsCount() == 0, MALFORMED);
        require(channel != Channel.COMPLETE || abi != Abi.UNKNOWN, MALFORMED);
        require((abi == Abi.ARM32) == (reply == Reply.UNSUPPORTED), MALFORMED);
        require((abi == Abi.UNKNOWN) == (reply == Reply.UNKNOWN), MALFORMED);
        if (sample.getFailed()) {
            require(channel == Channel.NO_RESULT && abi == Abi.UNKNOWN && bridge == Bridge.UNKNOWN &&
                legacy == Legacy.SKIPPED && sample.getLabelsCount() == 0 && sample.getComparisonsCount() == 0, MALFORMED);
        } else {
            // Only the complete bundled v26 profile is accepted in this comparison.
            require(legacy != Legacy.SKIPPED && sample.getComparisonsCount() == 3, MALFORMED);
            require(sample.getLabelsCount() == 0 || sample.getLabelsCount() == 3, MALFORMED);
        }
        return new Behavior(sample.getFailed(), abi, channel, sample.getDescriptorsList(), reply, legacy,
            values(Label.class, sample.getLabelsList()), bridge, values(Comparison.class, sample.getComparisonsList()));
    }

    public static Instrument instrument(byte[] bytes) {
        InstrumentSample sample = Wire.instrumentTrial(bytes);
        List<Quality> q = values(Quality.class, sample.getQualityList());
        Transport transport = value(Transport.class, sample.getTransport());
        int bits = 0;
        for (int mask : sample.getMasksList()) bits |= mask;
        int external = sample.getExternal();
        require(external < 2 || (bits & (1 << (external - 2))) != 0, MALFORMED);
        require(sample.getRegions() > 0 || sample.getBytesTotal() == 0, MALFORMED);
        if (sample.getFailed()) {
            require(q.isEmpty() && bits == 0 && external == 0 && sample.getRegions() == 0 &&
                sample.getThreads() == 0 && sample.getGlib() == 0 && transport == Transport.NONE, MALFORMED);
        } else {
            // Original read order: names, threads, executable regions, external paths, GLib, endpoints.
            require(q.size() == 6, MALFORMED);
            for (int i = 0; i < 5; i++) {
                require(q.get(i) != Quality.DEFAULT_ONLY && q.get(i) != Quality.NOT_PLANNED, MALFORMED);
            }
            require(q.get(0) == Quality.UNAVAILABLE ? bits == 0 : q.get(0) == q.get(2), MALFORMED);
            require(q.get(2) == Quality.UNAVAILABLE ? sample.getRegions() == 0 : q.get(2) == q.get(3), MALFORMED);
            require(q.get(1) != Quality.UNAVAILABLE || sample.getThreads() == 0, MALFORMED);
            require(q.get(3) != Quality.UNAVAILABLE || external == 0, MALFORMED);
            require(q.get(4) != Quality.UNAVAILABLE || sample.getGlib() == 0, MALFORMED);
            require(transport == Transport.NONE ||
                (q.get(5) != Quality.UNAVAILABLE && q.get(5) != Quality.NOT_PLANNED), MALFORMED);
        }
        return new Instrument(sample.getFailed(), q, sample.getMasksList(), sample.getThreads(), sample.getGlib(),
            sample.getRegions(), sample.getBytesTotal(), external, transport);
    }
}
