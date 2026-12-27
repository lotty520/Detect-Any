package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.mounttrial.*;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class MountRoundTest {
    private final MountRoundFacts.Profile profile = new MountRoundFacts.Profile(260,
        Arrays.asList("a", "b"), Arrays.asList("one", "two"));

    private static PartitionCheck partition(int slot) {
        return PartitionCheck.newBuilder().setSlot(slot).setRelation(Comparison.DIFFERENT).build();
    }

    private static MountRound.Builder valid() {
        return MountRound.newBuilder().setVersion(2)
            .setSample(MountSample.newBuilder().setVersion(1).setView(MountView.VIEW_COMPLETE)
                .setCount(200).setRegistration(Registration.ABSENT))
            .addDevices(Comparison.SAME).addDevices(Comparison.READ_UNAVAILABLE)
            .addPartitions(partition(4)).addPartitions(partition(1))
            .setCaState(CaState.CA_INCOMPLETE).addCaSlots(2);
    }

    private void reject(MountRound.Builder builder) {
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validateRound(builder.build().toByteArray(), profile));
    }

    @Test public void limitsAndOldEntryPoint() {
        MountRound.Builder b = valid().clearPartitions().clearCaSlots();
        for (int i = 1; i <= 5; i++) b.addPartitions(partition(i));
        for (int i = 1; i <= 6; i++) b.addCaSlots(i);
        b.addDevices(Comparison.SAME).addDevices(Comparison.DIFFERENT);
        byte[] bytes = b.build().toByteArray();
        MountRoundFacts.Profile maximum = new MountRoundFacts.Profile(1,
            Arrays.asList("a","b","c","d"), Arrays.asList("a","b","c","d","e","f"));
        MountRoundFacts facts = MountAdmission.validateRound(bytes, maximum);
        assertEquals(5, facts.partitions.size());
        assertEquals(6, facts.caSlots.size());
        assertEquals(4, facts.devices.size());
        assertThrows(UnsupportedOperationException.class, () -> facts.caSlots.clear());
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validate(bytes));
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validateRound(new byte[97], maximum));
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validateRound(
            b.addDevices(Comparison.SAME).build().toByteArray(), maximum));
    }

    @Test public void rejectCrossFieldAndProfileConflicts() {
        reject(valid().setVersion(1));
        reject(valid().clearSample());
        reject(valid().setSample(valid().getSample().toBuilder().setVersion(2)));
        reject(valid().setSample(valid().getSample().toBuilder().setView(MountView.VIEW_PARTIAL).clearCount()));
        reject(valid().setSample(valid().getSample().toBuilder().setView(MountView.VIEW_EMPTY)
            .clearCount().setRegistration(Registration.SKIPPED)).clearPartitions());
        reject(valid().addPartitions(partition(4)));
        reject(valid().addPartitions(partition(6)));
        reject(valid().addPartitions(PartitionCheck.newBuilder().setSlot(3)));
        reject(valid().setCaState(CaState.CA_UNCONFIGURED));
        reject(valid().addCaSlots(2));
        reject(valid().addCaSlots(1));
        reject(valid().addCaSlots(3));
        reject(valid().addCaSlots(7));
        reject(valid().clearDevices());
        reject(valid().setDevices(1, Comparison.UNSUPPORTED));
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validateRound(valid().build().toByteArray(), null));
    }
}
