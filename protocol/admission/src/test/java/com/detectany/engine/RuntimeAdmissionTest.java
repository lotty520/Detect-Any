package com.detectany.engine;

import com.detectany.protocol.Contract.Rejection;
import com.detectany.protocol.runtimetrial.*;
import java.util.Arrays;
import java.util.Collections;
import org.junit.Test;
import static org.junit.Assert.*;

public class RuntimeAdmissionTest {
    private static IntegritySample.Builder code() {
        return IntegritySample.newBuilder().setVersion(1).setState(CodeState.CODESTATE_LOCATED)
            .addAllEntries(Collections.nCopies(5, Entry.ENTRY_EQUAL)).setRelocations(true);
    }

    private static BehaviorSample.Builder behavior() {
        return BehaviorSample.newBuilder().setVersion(1).setFailed(false).setAbi(Abi.ABI_ARM64)
            .setChannel(Channel.CHANNEL_COMPLETE).setReply(Reply.REPLY_MATCH).setLegacy(Legacy.LEGACY_DEFAULT)
            .setBridge(Bridge.BRIDGE_CLEAR).addAllComparisons(Collections.nCopies(3, Comparison.COMPARISON_SAME));
    }

    private static InstrumentSample.Builder instrument() {
        return InstrumentSample.newBuilder().setVersion(1).setFailed(false)
            .addAllQuality(Collections.nCopies(6, Quality.QUALITY_OK)).setRegions(0).setBytesTotal(0)
            .setThreads(0).setGlib(0).setExternal(0).setTransport(Transport.TRANSPORT_NONE);
    }

    private static void reject(IntegritySample.Builder b) {
        assertThrows(Rejection.class, () -> RuntimeAdmission.integrity(b.build().toByteArray()));
    }
    private static void reject(BehaviorSample.Builder b) {
        assertThrows(Rejection.class, () -> RuntimeAdmission.behavior(b.build().toByteArray()));
    }
    private static void reject(InstrumentSample.Builder b) {
        assertThrows(Rejection.class, () -> RuntimeAdmission.instrument(b.build().toByteArray()));
    }

    @Test public void preserveRepeatedSlotsAndRequireLocatedReference() {
        ImportSlot slot = ImportSlot.newBuilder().setSymbol(6).setTarget(Target.TARGET_EQUAL).build();
        IntegritySample.Builder full = code().addAllSlots(Collections.nCopies(64, slot));
        assertEquals(64, RuntimeAdmission.integrity(full.build().toByteArray()).slots.size());
        reject(full.addSlots(slot));
        reject(code().setState(CodeState.CODESTATE_UNLOCATED));
        reject(code().clearEntries());
        reject(code().setRelocations(false).addSlots(slot));
        reject(code().addSlots(slot.toBuilder().setSymbol(0)));
        reject(code().addSlots(slot.toBuilder().setSymbol(7)));
        reject(code().setEntriesValue(0, 0));
    }

    @Test public void separateControlFailureFromNoMatch() {
        BehaviorSample.Builder full = behavior().addAllDescriptors(Collections.nCopies(32, true));
        assertEquals(32, RuntimeAdmission.behavior(full.build().toByteArray()).descriptors.size());
        reject(full.addDescriptors(false));
        reject(behavior().setChannel(Channel.CHANNEL_NO_RESULT).addDescriptors(false));
        reject(behavior().setAbi(Abi.ABI_ARM32));
        reject(behavior().setReply(Reply.REPLY_UNKNOWN));
        reject(behavior().setFailed(true));
        reject(behavior().addLabels(Label.LABEL_OTHER));
        reject(behavior().clearComparisons());
        reject(behavior().setLegacy(Legacy.LEGACY_SKIPPED));
    }

    @Test public void requireCoherentMappingAndEndpointCoverage() {
        InstrumentSample.Builder full = instrument().addAllMasks(Collections.nCopies(64, 127))
            .setExternal(8).setRegions(16384).setBytesTotal(Integer.MAX_VALUE);
        assertEquals(64, RuntimeAdmission.instrument(full.build().toByteArray()).masks.size());
        reject(full.addMasks(1));
        reject(instrument().setExternal(3).addMasks(1));
        reject(instrument().addMasks(128));
        reject(instrument().setBytesTotal(1));
        reject(instrument().setQuality(2, Quality.QUALITY_PARTIAL));
        reject(instrument().setQuality(1, Quality.QUALITY_UNAVAILABLE).setThreads(2));
        reject(instrument().setQuality(5, Quality.QUALITY_NOT_PLANNED).setTransport(Transport.TRANSPORT_DIRECT));
        reject(instrument().setFailed(true));
        reject(instrument().setQualityValue(0, 6));
        assertEquals(1, RuntimeAdmission.instrument(instrument().setQuality(0, Quality.QUALITY_UNAVAILABLE)
            .setExternal(1).build().toByteArray()).external);
    }

    @Test public void rejectMalformedFramesAndCrossUse() {
        byte[] valid = code().build().toByteArray();
        assertThrows(Rejection.class, () -> RuntimeAdmission.behavior(valid));
        assertThrows(Rejection.class, () -> RuntimeAdmission.instrument(behavior().build().toByteArray()));
        assertThrows(Rejection.class, () -> RuntimeAdmission.integrity(instrument().build().toByteArray()));
        for (byte[] raw : new byte[][] {null, {}, new byte[513], {8,1,16,2,32,0,8,1}, {8,1,16,2,32,0,48,1},
                {8,1,16,2,32,0,(byte) 0xc0,62,0}, Arrays.copyOf(valid, valid.length - 1)}) {
            assertThrows(Rejection.class, () -> RuntimeAdmission.integrity(raw));
        }
        reject(code().setVersion(2));
    }
}
