package com.detectany.protocol;

import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import org.junit.Test;
import static org.junit.Assert.*;

/** Byte-for-byte fixtures run on desktop Java and Android ART. */
public class InteropTest {
    private static final ByteString REQUEST = ByteString.copyFrom(new byte[16]);
    private static final PlatformContext PLATFORM = PlatformContext.newBuilder()
        .setOsId(1).setRuntimeId(1).setSdkBuild(Integer.MAX_VALUE).build();

    @Test public void requestBoundariesAndExtensions() {
        SessionRequest expected = SessionRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(REQUEST)
            .setScenarioId(1).setPlatform(PLATFORM).build();
        byte[] canonical = {8,1,16,0,26,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
            34,10,8,1,16,1,24,-1,-1,-1,-1,7,40,1};
        assertArrayEquals(canonical,expected.toByteArray());
        byte[] reordered = canonical.clone();
        reordered[0] = 16; reordered[1] = 0; reordered[2] = 8; reordered[3] = 1;
        assertEquals(expected,Wire.request(reordered,false,Limits.PILOT));
        byte[] extended = java.util.Arrays.copyOf(canonical,canonical.length+3);
        extended[canonical.length] = (byte)0xc0;
        extended[canonical.length+1] = 62;
        extended[canonical.length+2] = 1;
        assertEquals(expected,Wire.request(extended,false,Limits.PILOT));
        for (byte[] bad : new byte[][]{
            expected.toBuilder().clearMinor().build().toByteArray(),
            expected.toBuilder().setMajor(2).build().toByteArray(),
            expected.toBuilder().setPlatform(PLATFORM.toBuilder().setSdkBuild(Integer.MIN_VALUE)).build().toByteArray(),
            java.util.Arrays.copyOf(canonical,canonical.length-1)
        }) assertThrows(Contract.Rejection.class,() -> Wire.request(bad,false,Limits.PILOT));
        assertEquals(1,Wire.request(expected.toBuilder().setMinor(1).build().toByteArray(),false,Limits.PILOT).getMinor());
    }

    @Test public void replyAndExplicitZero() {
        EvaluationResponse r = EvaluationResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(REQUEST)
            .setStatus(EvaluationStatus.REJECTED)
            .setError(ErrorDetail.newBuilder().setReason(Reason.AUTHORIZATION).setRetryable(false)).build();
        byte[] expected = {8,1,16,0,26,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,32,7,90,4,8,12,16,0};
        assertArrayEquals(expected,r.toByteArray());
        assertEquals(r,Wire.response(expected,false,Limits.PILOT,REQUEST,SessionGrant.getDefaultInstance()));
        assertArrayEquals(new byte[]{8,0,16,0},RiskSummary.newBuilder().setScore(0).setConclusive(false).build().toByteArray());
    }
}
