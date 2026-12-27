package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.mounttrial.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class MountAdmissionTest {
    private static void reject(byte... bytes) {
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validate(bytes));
    }

    @Test public void nonCanonicalOrderAndLimits() {
        MountFacts facts = MountAdmission.validate(new byte[] {32, 5, 24, 1, 16, 4, 8, 1});
        assertEquals(Integer.valueOf(1), facts.count);
        assertEquals(MountFacts.Registration.PRESENT, facts.registration);
        MountSample.Builder sample = MountSample.newBuilder().setVersion(1)
            .setView(MountView.VIEW_COMPLETE).setRegistration(Registration.ABSENT);
        assertEquals(Integer.valueOf(65535), MountAdmission.validate(sample.setCount(65535).build().toByteArray()).count);
        reject(sample.setCount(65536).build().toByteArray());
        reject(sample.setCount(0).build().toByteArray());
        reject(sample.setCount(-1).build().toByteArray());
        reject(sample.clearCount().build().toByteArray());
        reject(sample.setView(MountView.VIEW_PARTIAL).setCount(1).build().toByteArray());
    }

    @Test public void rejectMalformedFramesBeforeStrategy() {
        reject((byte[]) null);
        reject();
        reject(new byte[33]);
        reject(new byte[] {8, 2, 16, 3, 32, 5});
        reject(new byte[] {8, 1, 16, 3});
        reject(new byte[] {8, 1, 8, 1, 16, 3, 32, 5});
        reject(new byte[] {8, 1, 16, 3, 32, 5, 40, 0});
        reject(new byte[] {8, 1, 16, 3, 32, 5, (byte) 0xc0, 62, 0});
        reject(new byte[] {8, 1, 18, 1, 3, 32, 5});
        reject(new byte[] {8, 1, 16, 8, 32, 5});
        reject(new byte[] {8, 1, 16, 3, 32, 7});
        reject(new byte[] {8, 1, 16, 1, 32, 5});
        reject(new byte[] {8, 1, 16, 3, 32, 1});
        reject(new byte[] {8, 1, 16, 3, 32, (byte) 0x80});
    }
}
