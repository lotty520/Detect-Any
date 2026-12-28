package com.detectany.online;

import com.detectany.fixture.SyntheticFullSamples;
import com.detectany.fixture.OnlineProfile;
import com.detectany.engine.CollectionResultV1;
import com.detectany.engine.OnlineDecision;
import com.detectany.evaluation.OnlineEvaluation;
import com.detectany.protocol.*;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.apptrial.*;
import com.detectany.protocol.endpointtrial.*;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.runtimetrial.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;
import org.junit.Test;
import static com.detectany.protocol.AndroidFullV1.Slot.*;
import static com.detectany.protocol.v1.ExecutionStatus.*;
import static org.junit.Assert.*;

public class FullProjectionTest {
    private static final ByteString SCAN = ByteString.copyFrom(new byte[16]);
    private static final ByteString OTHER = ByteString.copyFromUtf8("0000000000000001");

    static BoundSample.Builder body(Slot slot, byte[] value) {
        return BoundSample.newBuilder().setScanId(SCAN).setItemId(slot.item.getItemId())
            .setSample(ByteString.copyFrom(value));
    }

    static Map<Slot,byte[]> local() throws Exception {
        var rows = SyntheticFullSamples.samples(SyntheticFullSamples.guard().build());
        byte[] states = new byte[33];
        Arrays.fill(states, (byte)2);
        rows.put(PATHS, FullPaths.newBuilder().setVersion(1).setStates(ByteString.copyFrom(states)).build().toByteArray());
        rows.put(PROPERTIES, FullProperties.parseFrom(rows.get(PROPERTIES)).toBuilder()
            .addAllPredicates(Collections.nCopies(5,false)).build().toByteArray());
        rows.put(ENDPOINTS, EndpointSample.newBuilder().setVersion(1).setProfile(26)
            .setTable(UnixTable.RESTRICTED).addFiles(FileState.ABSENT).addFiles(FileState.ABSENT).build().toByteArray());
        rows.put(APPS, AppSample.newBuilder().setVersion(1).setState(AppState.COMPLETE)
            .addRelations(AppRelation.PIN_EQUAL).build().toByteArray());
        rows.put(POSTURE, SyntheticFullSamples.posture().setVpn(com.detectany.protocol.platformtrial.Reading.READING_NO)
            .addServices(1).build().toByteArray());
        rows.put(SCREEN, SyntheticFullSamples.screen().setApps(Apps.APPS_CONFIGURED)
            .addServices(Service.SERVICE_ENABLED).build().toByteArray());
        return rows;
    }

    static byte[] project(Map<Slot,byte[]> rows, Slot gap, ExecutionStatus state) throws Exception {
        FullProjection frame = new FullProjection(SCAN);
        for (Slot slot : AndroidOnlineV2.SLOTS) {
            if (slot == gap) {
                frame.gap(slot, SCAN, state);
                continue;
            }
            byte[] value = rows.get(slot);
            if (slot == POSTURE) value = PostureSample.parseFrom(value).toBuilder()
                .clearServices().setSettingsUnavailable(true).build().toByteArray();
            if (slot == SCREEN) value = ScreenSample.parseFrom(value).toBuilder()
                .clearServices().setApps(Apps.APPS_UNAVAILABLE).build().toByteArray();
            if (slot == INSTRUMENT) value = InstrumentSample.parseFrom(value).toBuilder()
                .setQuality(5, Quality.QUALITY_NOT_PLANNED).build().toByteArray();
            frame.add(slot, body(slot,value).build());
        }
        return frame.finish();
    }

    @Test public void allSourcesAndSingleSourceGaps() throws Exception {
        var rows = local();
        var accepted = CollectionDecoder.onlineFull(project(rows,null,null));
        assertEquals(12,accepted.samples.size());
        assertFalse(accepted.samples.containsKey(5));
        for (var slot : AndroidOnlineV2.SLOTS) {
            for (var status : new ExecutionStatus[]{NOT_CONFIGURED,PERMISSION_DENIED,FAILED}) {
                var decoded = CollectionDecoder.onlineFull(project(rows,slot,status));
                assertEquals(12,decoded.envelope.getBlocksCount());
                assertEquals(11,decoded.samples.size());
                assertFalse(decoded.samples.containsKey(slot.item.getItemId()));
                assertEquals(status,decoded.envelope.getBlocks(AndroidOnlineV2.SLOTS.indexOf(slot)).getStatus());
            }
        }
    }

    @Test public void onlyC5Changes() throws Exception {
        var rows = local();
        byte[] configured = project(rows,null,null);
        assertNotNull(rows.remove(APPS));
        assertArrayEquals(configured, project(rows,null,null));
        var decoded = CollectionDecoder.onlineFull(configured);
        assertEquals(2601,decoded.envelope.getPlan().getConfigVersion());
        assertEquals(Set.of(1,2,3,4,6,7,8,9,10,11,12,100),decoded.samples.keySet());
    }

    @Test public void preserveEachReasonThroughPolicyAndFormatting() throws Exception {
        var rows = local();
        var results = new ArrayDeque<CollectionResultV1>();
        try (var service = new OnlineEvaluation(OnlineProfile.create(), OnlineDecision.Policy.FULL, results::add)) {
            for (var slot : AndroidOnlineV2.SLOTS) {
                for (var status : new ExecutionStatus[]{NOT_CONFIGURED,PERMISSION_DENIED,FAILED}) {
                    service.accept(project(rows,slot,status));
                    var result = results.remove();
                    var item = result.items.get(AndroidOnlineV2.SLOTS.indexOf(slot));
                    assertEquals(12,result.coverage.planned);
                    assertEquals(slot.item.getItemId(),item.itemId);
                    assertTrue(item.observations.isEmpty());
                    assertEquals(status == NOT_CONFIGURED ? "UNCONFIGURED" :
                        status == PERMISSION_DENIED ? "ACCESS_DENIED" : "READ_FAILURE",item.reason);
                    assertEquals("INCOMPLETE",result.decision.coverage);
                    assertTrue(results.isEmpty());
                }
            }
        }
    }

    @Test public void rejectsPrivateInputsAndClosesFailedRound() throws Exception {
        var rows = local();
        for (var slot : new Slot[]{APPS,POSTURE,SCREEN,INSTRUMENT}) {
            var frame = new FullProjection(SCAN);
            assertThrows(Contract.Rejection.class, () -> frame.add(slot,body(slot,rows.get(slot)).build()));
            assertThrows(IllegalStateException.class, frame::finish);
        }
        var frame = new FullProjection(SCAN);
        frame.add(PATHS,body(PATHS,rows.get(PATHS)).build());
        assertThrows(Contract.Rejection.class, () -> frame.gap(PATHS,SCAN,FAILED));
        assertThrows(Contract.Rejection.class, () -> new FullProjection(SCAN).finish());
        assertThrows(Contract.Rejection.class, () -> new FullProjection(SCAN).gap(APPS,SCAN,FAILED));
        assertThrows(Contract.Rejection.class, () -> new FullProjection(SCAN).gap(PATHS,OTHER,FAILED));
        assertThrows(Contract.Rejection.class, () -> new FullProjection(SCAN)
            .add(PATHS,body(PATHS,rows.get(PATHS)).setScanId(OTHER).build()));
        assertThrows(Contract.Rejection.class, () -> new FullProjection(SCAN)
            .add(POSTURE,body(POSTURE,rows.get(POSTURE)).addGroups(1).addDomains(1).build()));
    }
}
