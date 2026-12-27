package com.detectany.online;

import com.detectany.collector.BoundedRunner;
import com.detectany.collector.Round;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.AndroidOnlineV2;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.v1.ExecutionStatus;
import com.google.protobuf.ByteString;
import java.security.SecureRandom;
import java.util.*;

/** One local registry per trusted plan. No sessions, offline frames or network access. */
final class FullRead implements AutoCloseable {
    interface Source {
        BoundSample read(ByteString scan) throws Exception;
    }

    private final EnumMap<Slot,Source> registry = new EnumMap<>(Slot.class);
    private final BoundedRunner runner = new BoundedRunner();
    private final SecureRandom random = new SecureRandom();

    FullRead(Map<Slot,Source> sources) {
        for (var entry : sources.entrySet()) {
            if (!AndroidOnlineV2.SLOTS.contains(entry.getKey())) throw new IllegalArgumentException("Unplanned source");
            registry.put(entry.getKey(),Objects.requireNonNull(entry.getValue()));
        }
        if (registry.isEmpty()) throw new IllegalArgumentException("Missing sources");
    }

    private static Round.Lane lane(Slot slot) {
        switch (slot) {
            case VIRTUAL: case POSTURE: case SCREEN: return Round.Lane.PLATFORM;
            case CODE: case BEHAVIOR: case INSTRUMENT: return Round.Lane.CPU;
            default: return Round.Lane.IO;
        }
    }

    byte[] collect(long start, long budget) throws InterruptedException {
        byte[] id = new byte[16];
        random.nextBytes(id);
        ByteString scan = ByteString.copyFrom(id);
        FullProjection projection = new FullProjection(scan);
        Set<Slot> denied = Collections.synchronizedSet(EnumSet.noneOf(Slot.class));
        List<Round.Slot> tasks = new ArrayList<>();
        List<com.detectany.protocol.v1.PlanItem> items = new ArrayList<>();
        for (Slot slot : AndroidOnlineV2.SLOTS) {
            Source source = registry.get(slot);
            if (source == null) continue;
            items.add(slot.item);
            tasks.add(new Round.Slot(slot.item,lane(slot),2048,Collections.emptySet(),() -> {
                try {
                    BoundSample sample = source.read(scan);
                    if (sample.getSerializedSize() > 2048) throw new IllegalArgumentException("Oversize sample");
                    return sample.toByteArray();
                } catch (SecurityException e) {
                    denied.add(slot);
                    throw e;
                }
            }));
        }
        var results = runner.run(new Round(AndroidOnlineV2.VERSION,AndroidOnlineV2.VERSION,tasks,items,
            System::nanoTime,start,budget));
        for (Slot slot : AndroidOnlineV2.SLOTS) {
            if (!registry.containsKey(slot)) {
                projection.gap(slot,scan,ExecutionStatus.NOT_CONFIGURED);
                continue;
            }
            var result = results.get(slot.item.getItemId());
            switch (result.state) {
                case READY:
                    projection.add(slot,com.detectany.protocol.Wire.boundSample(result.bytes()));
                    break;
                case FAILED:
                    projection.gap(slot,scan,denied.contains(slot) ? ExecutionStatus.PERMISSION_DENIED : ExecutionStatus.FAILED);
                    break;
                case TIMEOUT: case CANCELLED: throw new InterruptedException("Round stopped");
                default: throw new IllegalStateException("Reader unavailable");
            }
        }
        if (Thread.currentThread().isInterrupted() || System.nanoTime()-start >= budget)
            throw new InterruptedException("Round stopped");
        return projection.finish();
    }

    @Override public void close() { runner.close(); }
}
