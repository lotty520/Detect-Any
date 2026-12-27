package com.detectany.protocol;

import com.detectany.fixture.OnlineSample;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import org.junit.Test;
import static org.junit.Assert.*;

public class OnlineQuickTest {
    @Test public void closedRegistryAndNestedExtensions() {
        CollectionEnvelope e = OnlineSample.frame(false);
        assertEquals(4, CollectionDecoder.onlineQuick(e.toByteArray()).samples.size());
        ByteString extension = ByteString.copyFrom(new byte[]{(byte)0xc0, 62, 1});
        byte[] nested = e.toBuilder().setBlocks(0, e.getBlocks(0).toBuilder()
            .setPayload(e.getBlocks(0).getPayload().concat(extension))).build().toByteArray();
        byte[] extended = e.toByteString().concat(extension).toByteArray();
        for (byte[] old : new byte[][]{extended, nested, e.toBuilder().setMinor(1).build().toByteArray()}) {
            assertEquals(4, CollectionDecoder.decode(old, 2601).samples.size());
            reject(old);
        }
        reject(e.toBuilder().setMajor(2).build().toByteArray());
        reject(e.toBuilder().setPlatform(e.getPlatform().toBuilder().setOsId(2)).build().toByteArray());
        reject(e.toBuilder().setPlan(e.getPlan().toBuilder().setConfigVersion(2)).build().toByteArray());
        reject(e.toBuilder().setPlan(AndroidFullV1.plan(2601)).build().toByteArray());
        reject(e.toBuilder().setPlan(AndroidFullV1.plan(2601).toBuilder().setPlanVersion(2)).build().toByteArray());
        reject(e.toBuilder().setScanId(ByteString.copyFromUtf8("0123456789abcdef")).build().toByteArray());
        reject(e.toBuilder().removeBlocks(1).build().toByteArray());
        reject(e.toBuilder().addBlocks(e.getBlocks(0)).build().toByteArray());
        for (int size : new int[]{0, 1, 16384, 16385}) reject(new byte[size]);
        for (int i = 0; i < 4; i++) e = OnlineSample.gap(e, i);
        assertTrue(CollectionDecoder.decode(e.toByteArray(), 2601).samples.isEmpty());
        reject(e.toByteArray());
    }

    private static void reject(byte[] bytes) {
        assertThrows(Contract.Rejection.class, () -> CollectionDecoder.onlineQuick(bytes));
    }
}
