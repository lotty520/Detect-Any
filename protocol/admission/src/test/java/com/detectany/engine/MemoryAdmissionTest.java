package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.memorytrial.*;
import java.util.Arrays;
import org.junit.Test;
import static org.junit.Assert.*;

public class MemoryAdmissionTest {
    private static MemorySample.Builder sample() {
        return MemorySample.newBuilder().setVersion(1).setVisibility(Visibility.VISIBLE)
            .setMappings(1).setExecAnon(0).setSmapsRead(false).setLoaders(1).setDirty(0)
            .setDescriptors(0).setUncovered(0).setReviewed(false).setTarget(0);
    }

    private static void reject(MemorySample.Builder b) {
        reject(b.build().toByteArray());
    }

    private static void reject(byte[] bytes) {
        assertThrows(Contract.Rejection.class, () -> MemoryAdmission.validate(bytes));
    }

    @Test public void rejectInconsistentStatesAndPartialResults() {
        reject(sample().setMappings(0));
        reject(sample().setExecAnon(2));
        reject(sample().setUncovered(2));
        reject(sample().setDirty(1));
        reject(sample().setReviewed(true).setVisibility(Visibility.UNAVAILABLE));
        reject(sample().setTarget(1));
        reject(sample().setReviewed(true).addSources(Source.newBuilder().setRole(Role.ENGINE).setRoot(2)));
        reject(sample().addLabels(Label.newBuilder().setBacking(0).setFragment(0)));
        reject(sample().addLabels(Label.newBuilder().setBacking(1).setFragment(0)));
        reject(sample().setExecAnon(1).addLabels(Label.newBuilder().setBacking(0).setFragment(1)));
        MemorySample.Builder failed = sample().setMappings(0).setLoaders(0).setVisibility(Visibility.FAILED);
        assertEquals(MemoryFacts.Visibility.FAILED, MemoryAdmission.validate(failed.build().toByteArray()).visibility);
        reject(failed.setDescriptors(1));
    }

    @Test public void fullBudgetAndOverflow() {
        MemorySample.Builder b = sample().setMappings(16384).setExecAnon(16320).setSmapsRead(true)
            .setDirty(64).setLoaders(1024).setDescriptors(64).setUncovered(64).setReviewed(true).setTarget(1);
        for (int i = 0; i < 64; i++) {
            b.addLabels(Label.newBuilder().setBacking(2).setFragment(2));
            b.addSources(Source.newBuilder().setRole(Role.BRIDGE).setRoot(1024));
        }
        assertEquals(64, MemoryAdmission.validate(b.build().toByteArray()).sources.size());
        reject(b.clone().setMappings(16385));
        reject(b.clone().setLoaders(1025));
        reject(b.clone().setUncovered(65));
        reject(b.clone().setDescriptors(65));
        reject(b.clone().setDirty(65));
        reject(b.clone().addLabels(b.getLabels(0)));
        reject(b.clone().addSources(b.getSources(0)));
    }

    @Test public void malformedAndCrossProtocol() {
        reject((byte[]) null);
        reject(new byte[1025]);
        reject(sample().setVersion(2));
        reject(sample().setVisibilityValue(5));
        reject(sample().clearReviewed());
        reject(sample().addLabels(Label.newBuilder().setFragment(1)));
        byte[] valid = sample().build().toByteArray();
        assertThrows(Contract.Rejection.class, () -> EndpointAdmission.validate(valid,
            new EndpointFacts.Profile(java.util.Collections.singletonList(
                new EndpointFacts.Target("test", "C", "HOOK", null, false)), false)));
        for (int tag : new int[] {8, 112}) {
            byte[] invalid = Arrays.copyOf(valid, valid.length + 2);
            invalid[valid.length] = (byte) tag;
            invalid[valid.length + 1] = 1;
            reject(invalid);
        }
    }
}
