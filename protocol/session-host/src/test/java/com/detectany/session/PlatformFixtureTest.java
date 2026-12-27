package com.detectany.session;

import com.detectany.protocol.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;
import org.junit.Test;
import static com.detectany.session.SessionTest.*;
import static org.junit.Assert.*;

/** Test registry only. Numbers outside Android/native are not released platform assignments. */
public class PlatformFixtureTest {
    enum Runtime {
        ANDROID(1,1), IOS(2,1), HARMONY(3,1), BROWSER(4,2), WEBVIEW(1,3);
        final PlatformContext context;
        Runtime(int os, int runtime) {
            context = PlatformContext.newBuilder().setOsId(os).setRuntimeId(runtime).setSdkBuild(1).build();
        }
    }

    @Test public void platformAndImplementationAreIndependentOfEnvelope() {
        try (MemorySession host = new MemorySession(OWNER,() -> 1,MemorySession.Proof.NOT_NEEDED)) {
            for (Runtime platform : Runtime.values()) {
                byte[] request = REQUEST.toBuilder().setPlatform(platform.context).build().toByteArray();
                assertEquals(platform.context,Wire.request(request,false,Limits.PILOT).getPlatform());
                assertEquals(platform == Runtime.ANDROID,host.open(OWNER,request).hasGrant());
                boolean page = platform == Runtime.WEBVIEW || platform == Runtime.BROWSER;
                for (boolean merged : new boolean[]{true,false}) {
                    SessionGrant.Builder plan = SessionGrant.newBuilder().setScanId(KEY).setSessionId(KEY)
                        .setChallenge(ByteString.copyFrom(new byte[32])).setPlan(AndroidQuickV1.VERSION)
                        .setIssuedAtMs(1).setExpiresAtMs(1001).setDeadlineMs(1000);
                    CollectionEnvelope.Builder envelope = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0)
                        .setPlatform(platform.context).setScanId(KEY).setPlan(AndroidQuickV1.VERSION);
                    for (int i=1;i<=2;i++) {
                        int implementation = merged || i == 2 ? 14 : 15;
                        int capability = page ? 40 : 30;
                        PlanItem item = AndroidQuickV1.item(i,1,true).toBuilder().setCollectorId(implementation)
                            .setCapabilityId(capability).setTargetSetId(capability).setSourceRole(i).build();
                        plan.addItems(item);
                        envelope.addBlocks(ObservationBlock.newBuilder().setItemId(i).setCollectorId(implementation)
                            .setImplementationVersion(1).setCapabilityId(capability).setSchemaId(1).setSchemaVersion(1)
                            .setStatus(ExecutionStatus.UNSUPPORTED).setReason(Reason.NOT_SUPPORTED)
                            .setCoverage(ItemCoverage.newBuilder().setPlanned(1).setAttempted(0)
                                .setResolved(0).setProgress(Progress.NOT_STARTED)));
                    }
                    SessionGrant grant = plan.build();
                    byte[] raw = EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setSessionId(KEY)
                        .setRequestId(KEY).setChallenge(grant.getChallenge()).setEnvelope(envelope.build().toByteString())
                        .build().toByteArray();
                    Map<Integer,Wire.Block> rows = Wire.submission(raw,false,Limits.PILOT,KEY,platform.context,grant);
                    assertEquals(2,rows.size());
                    assertEquals(14,rows.get(2).header.getCollectorId());
                    if (page) {
                        assertThrows(Contract.Rejection.class, () ->
                            Wire.submission(raw,false,Limits.PILOT,KEY,AndroidQuickV1.PLATFORM,grant));
                        SessionGrant nativePlan = grant.toBuilder().setItems(0,AndroidQuickV1.item(1,1,true)).build();
                        assertNull(Wire.submission(raw,false,Limits.PILOT,KEY,platform.context,nativePlan).get(1));
                    }
                }
            }
        }
    }
}
