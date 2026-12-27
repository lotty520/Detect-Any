package com.detectany.online;

import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.AndroidOnlineV2;
import com.detectany.protocol.FullAvailability;
import com.detectany.protocol.endpointtrial.EndpointSample;
import com.detectany.protocol.endpointtrial.UnixRelation;
import com.detectany.protocol.endpointtrial.UnixTable;
import com.detectany.protocol.memorytrial.MemorySample;
import com.detectany.protocol.mounttrial.CaState;
import com.detectany.protocol.mounttrial.MountLayout;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.runtimetrial.*;
import com.detectany.protocol.v1.ExecutionStatus;
import com.google.protobuf.ByteString;
import com.google.protobuf.MessageLite;
import java.util.Collections;
import java.util.EnumSet;
import org.junit.Test;
import static org.junit.Assert.*;

/** Independent complete and one-missing readings for every structural source. */
public class FullAvailabilityTest {
    private final EnumSet<Slot> seen = EnumSet.noneOf(Slot.class);

    private void pair(Slot slot, MessageLite complete, MessageLite partial, int total) {
        assertTrue(seen.add(slot));
        AndroidOnlineV2.validateSample(slot, complete.toByteArray());
        AndroidOnlineV2.validateSample(slot, partial.toByteArray());
        var a = FullAvailability.of(complete);
        var b = FullAvailability.of(partial);
        assertEquals(total,a.planned);
        assertEquals(total,b.planned);
        assertEquals(total,a.resolved);
        assertEquals(total-1,b.resolved);
        assertEquals(ExecutionStatus.OK,a.status);
        assertEquals(ExecutionStatus.PARTIAL,b.status);
    }

    @Test public void perSourceAvailability() throws Exception {
        var rows = FullProjectionTest.local();
        var paths = FullPaths.parseFrom(rows.get(Slot.PATHS));
        var states = paths.getStates().toByteArray();
        states[0] = 1;
        pair(Slot.PATHS,paths,paths.toBuilder().setStates(ByteString.copyFrom(states)).build(),33);
        var mounts = MountLayout.parseFrom(rows.get(Slot.MOUNTS));
        pair(Slot.MOUNTS,mounts,mounts.toBuilder().setRound(mounts.getRound().toBuilder()
            .setCaState(CaState.CA_INCOMPLETE)).build(),2);
        var properties = FullProperties.parseFrom(rows.get(Slot.PROPERTIES));
        pair(Slot.PROPERTIES,properties,properties.toBuilder().setPairs(0,0).build(),12);
        var endpoints = EndpointSample.parseFrom(rows.get(Slot.ENDPOINTS));
        pair(Slot.ENDPOINTS,endpoints.toBuilder().setTable(UnixTable.READ)
            .addAllRelations(Collections.nCopies(6,UnixRelation.NONE)).build(),endpoints,3);
        var memory = MemorySample.parseFrom(rows.get(Slot.MEMORY));
        pair(Slot.MEMORY,memory,memory.toBuilder().setSmapsRead(false).build(),4);
        var code = IntegritySample.parseFrom(rows.get(Slot.CODE));
        pair(Slot.CODE,code,code.toBuilder().setEntries(0,Entry.ENTRY_UNAVAILABLE).build(),6);
        var behavior = BehaviorSample.parseFrom(rows.get(Slot.BEHAVIOR)).toBuilder()
            .addAllLabels(Collections.nCopies(3,Label.LABEL_OTHER)).build();
        pair(Slot.BEHAVIOR,behavior,behavior.toBuilder().setLabels(2,Label.LABEL_UNAVAILABLE).build(),10);
        var passive = InstrumentSample.parseFrom(rows.get(Slot.INSTRUMENT)).toBuilder()
            .setQuality(5,Quality.QUALITY_NOT_PLANNED).build();
        pair(Slot.INSTRUMENT,passive,passive.toBuilder().setQuality(1,Quality.QUALITY_UNAVAILABLE).build(),5);
        var virtual = VirtualSample.parseFrom(rows.get(Slot.VIRTUAL)).toBuilder()
            .setProfile(Profile.PROFILE_SYSTEM).setBasis(Basis.BASIS_USER_TYPE).setSensors(true).build();
        pair(Slot.VIRTUAL,virtual,virtual.toBuilder().setSensors(false).build(),3);
        var posture = PostureSample.parseFrom(rows.get(Slot.POSTURE)).toBuilder().clearServices()
            .setSettingsUnavailable(true).setTelephony(Reading.READING_NO).setPresent(Reading.READING_NO).build();
        pair(Slot.POSTURE,posture,posture.toBuilder().setPresent(Reading.READING_UNKNOWN).build(),3);
        var screen = ScreenSample.parseFrom(rows.get(Slot.SCREEN)).toBuilder().clearServices()
            .setApps(Apps.APPS_UNAVAILABLE).setRecording(Recording.RECORDING_NOT_VISIBLE)
            .setDisplay(Access.ACCESS_COMPLETE).setInput(Input.INPUT_NONE).setHistory(History.HISTORY_ACTIVE).build();
        pair(Slot.SCREEN,screen,screen.toBuilder().setTouchUnavailable(true).build(),7);
        var guard = GuardSample.parseFrom(rows.get(Slot.GUARD));
        pair(Slot.GUARD,guard,guard.toBuilder().setDex(Baseline.BASELINE_NOT_CONFIGURED).build(),3);
        assertEquals(EnumSet.copyOf(AndroidOnlineV2.SLOTS),seen);
    }
}
