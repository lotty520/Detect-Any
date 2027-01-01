package com.detectany.protocol;

import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import org.junit.Test;
import static org.junit.Assert.*;

public class SemanticsTest {
    @Test public void receivingAnAuthenticatedGrantStillRequiresLocalAuthorization() {
        ByteString id = ByteString.copyFrom(new byte[16]);
        SessionGrant grant = SessionGrant.newBuilder().setSessionId(id).setScanId(id)
            .setChallenge(ByteString.copyFrom(new byte[32])).setIssuedAtMs(100).setExpiresAtMs(200)
            .setDeadlineMs(50).setPlan(AndroidQuickV1.VERSION).addAllItems(AndroidQuickV1.ITEMS).build();
        byte[] raw = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
            .setStatus(SessionStatus.GRANTED).setGrant(grant).build().toByteArray();
        assertEquals(grant, Wire.sessionForPlan(raw, Limits.PILOT, id, AndroidQuickV1.VERSION,
            AndroidQuickV1.ITEMS, 149).getGrant());
        for (long now : new long[]{99, 150, 200, Long.MAX_VALUE}) {
            assertThrows(Contract.Rejection.class, () -> Wire.sessionForPlan(raw, Limits.PILOT, id,
                AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS, now));
        }
        assertThrows(Contract.Rejection.class, () -> Wire.sessionForPlan(raw, Limits.PILOT, id,
            AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS.subList(0, 3), 100));
        assertThrows(Contract.Rejection.class, () -> Wire.sessionForPlan(raw, Limits.PILOT, id,
            AndroidOnlineV2.VERSION.toBuilder().setConfigVersion(47).build(), AndroidQuickV1.ITEMS, 100));
        assertThrows(Contract.Rejection.class, () -> Wire.sessionForPlan(raw, Limits.PILOT, ByteString.EMPTY,
            AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS, 100));
        assertThrows(Contract.Rejection.class, () -> Wire.grant(raw, false, Limits.PILOT, id,
            grant.toBuilder().setDeadlineMs(49).build()));
    }

    @Test public void inconsistentBudgets() {
        for (int invalid : new int[] {-1, 0, 4097, Integer.MAX_VALUE}) {
            assertThrows(Contract.Rejection.class, () ->
                new Limits(18432, 16384, 6144, invalid, 8, 4096, 65536, 16, 256, 128));
        }
        assertThrows(Contract.Rejection.class, () ->
            new Limits(1000, 2000, 3000, 4000, 8, 4096, 65536, 16, 256, 128));
    }

    @Test public void statusMustAgreeWithPayloadAndProgress() {
        ObservationBlock.Builder b = ObservationBlock.newBuilder().setStatus(ExecutionStatus.TIMEOUT)
            .setReason(Reason.DEADLINE).setCoverage(ItemCoverage.newBuilder().setPlanned(4).setProgress(Progress.UNKNOWN));
        Semantics.block(b.build());
        b.setPayload(ByteString.copyFromUtf8("x"));
        assertThrows(Contract.Rejection.class, () -> Semantics.block(b.build()));
        b.setStatus(ExecutionStatus.OK).setReason(Reason.NONE);
        assertThrows(Contract.Rejection.class, () -> Semantics.block(b.build()));
        b.setCoverage(ItemCoverage.newBuilder().setProgress(Progress.FINISHED)
            .setPlanned(4).setAttempted(5).setResolved(5));
        assertThrows(Contract.Rejection.class, () -> Semantics.block(b.build()));
    }

    @Test public void noFallbackForConflictingResponses() {
        EvaluationResponse.Builder r = EvaluationResponse.newBuilder().setMajor(1)
            .setStatus(EvaluationStatus.REJECTED).setError(ErrorDetail.newBuilder().setReason(Reason.AUTHORIZATION));
        Semantics.response(r.build());
        r.setRisk(RiskSummary.newBuilder().setScore(0));
        assertThrows(Contract.Rejection.class, () -> Semantics.response(r.build()));
        r.clearRisk().setError(r.getError().toBuilder().setRetryable(true));
        assertThrows(Contract.Rejection.class, () -> Semantics.response(r.build()));
        SessionResponse s = SessionResponse.newBuilder().setMajor(1).setStatus(SessionStatus.GRANTED)
            .setError(r.getError()).build();
        assertThrows(Contract.Rejection.class, () -> Semantics.session(s));
    }
}
