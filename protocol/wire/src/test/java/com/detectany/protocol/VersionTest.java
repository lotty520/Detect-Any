package com.detectany.protocol;

import com.detectany.protocol.v1.*;
import com.google.protobuf.CodedOutputStream;
import java.io.ByteArrayOutputStream;
import org.junit.Test;
import static org.junit.Assert.*;

public class VersionTest {
    @Test public void quickGrantKeepsItsExistingItemIdsAndOrder() {
        assertEquals(4, AndroidQuickV1.ITEMS.size());
        for (int cap = 1; cap <= 4; cap++)
            assertEquals(AndroidQuickV1.item(10 + cap, cap, true), AndroidQuickV1.ITEMS.get(cap - 1));
        assertThrows(UnsupportedOperationException.class, AndroidQuickV1.ITEMS::clear);
    }

    @Test public void presenceAndMinorExtension() throws Exception {
        // Archived v1.0 application, with explicit minor=0.
        byte[] initial = {8,1,16,0,26,16, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
            34,6,8,1,16,1,24,1,40,1};
        SessionRequest request = SessionRequest.parseFrom(initial);
        assertTrue(request.hasMinor());
        assertEquals(16, request.getRequestId().size());
        Contract.version(request.getMajor(), request.getMinor());
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        request.toBuilder().setMinor(1).build().writeTo(bytes);
        CodedOutputStream extra = CodedOutputStream.newInstance(bytes);
        extra.writeUInt32(1000, 123);
        extra.flush();
        SessionRequest next = SessionRequest.parseFrom(bytes.toByteArray());
        Contract.version(next.getMajor(), next.getMinor());
        assertEquals(request.getRequestId(), next.getRequestId());
        assertThrows(Contract.Rejection.class, () -> Contract.version(2, 0));
        assertFalse(RiskSummary.getDefaultInstance().hasScore());
        assertTrue(RiskSummary.parseFrom(new byte[] {8, 0}).hasScore());
    }
}
