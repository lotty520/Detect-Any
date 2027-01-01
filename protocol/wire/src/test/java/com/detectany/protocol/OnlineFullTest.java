package com.detectany.protocol;

import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import org.junit.Test;
import static org.junit.Assert.*;

public class OnlineFullTest {
    private static final ByteString SCAN = ByteString.copyFrom(new byte[16]);

    private static ObservationBlock gap(PlanItem item) {
        return ObservationBlock.newBuilder().setItemId(item.getItemId()).setCollectorId(item.getCollectorId())
            .setCapabilityId(item.getCapabilityId()).setImplementationVersion(1)
            .setSchemaId(item.getSchemaId()).setSchemaVersion(1)
            .setStatus(ExecutionStatus.NOT_CONFIGURED).setReason(Reason.UNCONFIGURED)
            .setCoverage(ItemCoverage.newBuilder().setProgress(Progress.NOT_STARTED)
                .setPlanned(1).setAttempted(0).setResolved(0)).build();
    }

    private static CollectionEnvelope frame(PlanRef plan, Iterable<PlanItem> items) {
        CollectionEnvelope.Builder b = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0)
            .setScanId(SCAN).setPlatform(AndroidQuickV1.PLATFORM).setPlan(plan);
        for (PlanItem item : items) b.addBlocks(gap(item));
        return b.build();
    }

    private static ObservationBlock payload(ObservationBlock header, BoundSample.Builder body) {
        return header.toBuilder().setStatus(ExecutionStatus.OK).setReason(Reason.NONE)
            .setCoverage(ItemCoverage.newBuilder().setProgress(Progress.FINISHED)
                .setPlanned(1).setAttempted(1).setResolved(1)).setPayload(body.build().toByteString()).build();
    }

    @Test public void explicitRegistryCannotBeConfusedWithOfflinePlan() {
        java.util.List<PlanItem> retired = new java.util.ArrayList<>();
        for (AndroidFullV1.Slot slot : AndroidFullV1.Slot.values()) retired.add(slot.item);
        CollectionEnvelope old = frame(AndroidOnlineV2.VERSION.toBuilder().setPlanVersion(1).build(), retired);
        assertEquals(13, old.getBlocksCount());
        reject(old);
        CollectionEnvelope e = frame(AndroidOnlineV2.VERSION, AndroidOnlineV2.ITEMS);
        assertEquals(12,e.getBlocksCount());
        reject(e);
        BoundSample.Builder body = BoundSample.newBuilder().setScanId(SCAN).setItemId(100)
            .setSample(GuardSample.newBuilder().setVersion(1).setSignature(Baseline.BASELINE_NOT_CONFIGURED)
                .setDex(Baseline.BASELINE_NOT_CONFIGURED)
                .setTraced(com.detectany.protocol.platformtrial.Reading.READING_NO).build().toByteString());
        int last = e.getBlocksCount()-1;
        ObservationBlock guard = e.getBlocks(last);
        CollectionEnvelope valid = e.toBuilder().setBlocks(last,payload(guard,body)).build();
        assertTrue(CollectionDecoder.onlineFull(valid.toByteArray()).samples.containsKey(100));
        assertThrows(Contract.Rejection.class, () -> CollectionDecoder.onlineQuick(valid.toByteArray()));
        reject(valid.toBuilder().addBlocks(gap(AndroidFullV1.Slot.APPS.item)).build());
        reject(valid.toBuilder().removeBlocks(1).build());
        reject(valid.toBuilder().setPlan(AndroidOnlineV2.VERSION.toBuilder().setConfigVersion(47)).build());
        reject(valid.toBuilder().setPlan(AndroidOnlineV2.VERSION.toBuilder().setPlanVersion(99)).build());
        reject(valid.toBuilder().setScanId(ByteString.copyFromUtf8("0123456789abcdef")).build());
        reject(valid.toBuilder().setBlocks(last,payload(guard,body.clone().addDomains(1))).build());
        reject(valid.toBuilder().setBlocks(last,payload(guard,body.clone().addGroups(1))).build());
        reject(valid.toBuilder().setBlocks(last,payload(guard,body.clone().setItemId(2))).build());
        reject(valid.toBuilder().setBlocks(last,payload(guard,body.clone().setSample(body.getSample()
            .concat(ByteString.copyFrom(new byte[]{(byte)0xc0,62,1}))))).build());
    }

    @Test public void propertyAreasRequireExplicitOnlineVersionAndConsistentRows() {
        AndroidFullV1.Slot slot = AndroidFullV1.Slot.PROPERTIES;
        FullProperties old = FullProperties.newBuilder().setVersion(1)
            .addAllPredicates(java.util.Collections.nCopies(5,false))
            .addAllPairs(java.util.Collections.nCopies(6,1)).setBoot(1)
            .setDebug(false).setResidue(false).setTestKeys(false).build();
        AndroidOnlineV2.validateSample(slot,old.toByteArray());
        assertEquals(old,Wire.fullProperties(old.toByteArray()));
        FullProperties missing = old.toBuilder().setVersion(2).setAreasAvailable(false).build();
        FullProperties available = missing.toBuilder().setAreasAvailable(true).build();
        AndroidOnlineV2.validateSample(slot,missing.toByteArray());
        AndroidOnlineV2.validateSample(slot,available.toByteArray());
        AndroidOnlineV2.validateSample(slot,available.toBuilder().addAreas(1).build().toByteArray());
        assertEquals(12,FullAvailability.of(old).planned);
        assertEquals(13,FullAvailability.of(available).resolved);
        assertEquals(12,FullAvailability.of(missing).resolved);
        assertEquals(ExecutionStatus.PARTIAL,FullAvailability.of(missing).status);
        assertThrows(Contract.Rejection.class, () -> Wire.fullProperties(missing.toByteArray()));
        for (FullProperties invalid : new FullProperties[]{
                old.toBuilder().setAreasAvailable(true).build(),old.toBuilder().setAreasAvailable(false).build(),
                missing.toBuilder().clearAreasAvailable().build(),missing.toBuilder().addAreas(1).build(),
                available.toBuilder().setVersion(3).build()}) {
            assertThrows(Contract.Rejection.class, () -> AndroidOnlineV2.validateSample(slot,invalid.toByteArray()));
        }
        for (byte[] extra : new byte[][]{{72,1},{80,0}}) {
            byte[] bytes = missing.toByteString().concat(ByteString.copyFrom(extra)).toByteArray();
            assertThrows(Contract.Rejection.class, () -> AndroidOnlineV2.validateSample(slot,bytes));
        }
    }

    @Test public void serviceRelationshipsRemainLocal() {
        AndroidOnlineV2.check(PostureSample.newBuilder().setSettingsUnavailable(true).build());
        AndroidOnlineV2.check(ScreenSample.newBuilder().setApps(Apps.APPS_UNAVAILABLE).build());
        assertThrows(Contract.Rejection.class, () -> AndroidOnlineV2.check(PostureSample.newBuilder()
            .setSettingsUnavailable(true).addServices(1).build()));
        assertThrows(Contract.Rejection.class, () -> AndroidOnlineV2.check(ScreenSample.newBuilder()
            .setApps(Apps.APPS_CONFIGURED).build()));
        assertThrows(Contract.Rejection.class, () -> AndroidOnlineV2.check(ScreenSample.newBuilder()
            .setApps(Apps.APPS_UNAVAILABLE).addServices(Service.SERVICE_ENABLED).build()));
    }

    private void reject(CollectionEnvelope e) {
        assertThrows(Contract.Rejection.class, () -> CollectionDecoder.onlineFull(e.toByteArray()));
    }
}
