package com.detectany.online;

import com.detectany.protocol.*;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.v1.ExecutionStatus;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.util.EnumMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import static org.junit.Assert.*;

public class FullReadTest {
    private static BoundSample guard(ByteString scan, Reading traced) {
        return BoundSample.newBuilder().setItemId(100).setScanId(scan)
            .setSample(GuardSample.newBuilder().setVersion(1).setTraced(traced)
                .setSignature(Baseline.BASELINE_NOT_CONFIGURED).setDex(Baseline.BASELINE_NOT_CONFIGURED)
                .build().toByteString()).build();
    }

    private static byte[] collect(FullRead reader) throws InterruptedException {
        return reader.collect(System.nanoTime(),TimeUnit.MILLISECONDS.toNanos(2500));
    }

    @Test public void deniedFailuresAndMissingStayDistinctAcrossFreshRounds() throws Exception {
        var sources = new EnumMap<Slot,FullRead.Source>(Slot.class);
        sources.put(Slot.PATHS,scan -> { throw new SecurityException(); });
        sources.put(Slot.MOUNTS,scan -> { throw new IOException(); });
        sources.put(Slot.GUARD,scan -> guard(scan,Reading.READING_NO));
        try (var reader = new FullRead(sources)) {
            sources.clear();
            var first = CollectionDecoder.onlineFull(collect(reader));
            assertEquals(12,first.envelope.getBlocksCount());
            assertEquals(1,first.samples.size());
            assertEquals(ExecutionStatus.PERMISSION_DENIED,first.envelope.getBlocks(0).getStatus());
            assertEquals(ExecutionStatus.FAILED,first.envelope.getBlocks(1).getStatus());
            assertEquals(ExecutionStatus.NOT_CONFIGURED,first.envelope.getBlocks(2).getStatus());
            assertEquals(ExecutionStatus.PARTIAL,FullAvailability.of(first.samples.get(100)).status);
            var second = CollectionDecoder.onlineFull(collect(reader));
            assertNotEquals(first.envelope.getScanId(),second.envelope.getScanId());
        }
    }

    @Test public void noUnplannedSourceOrStaleResultCanBeUsed() throws Exception {
        var sources = new EnumMap<Slot,FullRead.Source>(Slot.class);
        sources.put(Slot.APPS,scan -> { throw new AssertionError(); });
        assertThrows(IllegalArgumentException.class,() -> new FullRead(sources));
        sources.clear();
        sources.put(Slot.GUARD,scan -> guard(ByteString.copyFrom(new byte[16]),Reading.READING_NO));
        try (var reader = new FullRead(sources)) {
            assertThrows(Contract.Rejection.class,() -> collect(reader));
        }
        sources.put(Slot.GUARD,scan -> guard(scan,Reading.READING_UNKNOWN));
        try (var reader = new FullRead(sources)) {
            assertThrows(IllegalStateException.class,() -> collect(reader));
        }
    }

    @Test public void expiredOrClosedRoundNeverStartsReaders() {
        var calls = new AtomicInteger();
        var sources = new EnumMap<Slot,FullRead.Source>(Slot.class);
        sources.put(Slot.GUARD,scan -> {
            calls.incrementAndGet();
            return guard(scan,Reading.READING_NO);
        });
        var reader = new FullRead(sources);
        try {
            assertThrows(InterruptedException.class,() -> reader.collect(System.nanoTime()-10000,100));
        } finally {
            reader.close();
        }
        assertThrows(InterruptedException.class,() -> collect(reader));
        assertEquals(0,calls.get());
    }
}
