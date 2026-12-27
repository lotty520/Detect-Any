package com.detectany.collector;

import com.detectany.protocol.v1.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class RoundTest {
    static final PlanRef PLAN = PlanRef.newBuilder().setPlanId(1).setPlanVersion(1)
        .setConfigVersion(1).setRegistryVersion(1).build();
    static Round.Slot slot(int n, int dep, Callable<byte[]> read) {
        PlanItem item = PlanItem.newBuilder().setItemId(n).setCapabilityId(n).setTargetSetId(n)
            .setCollectorId(1).setImplementationVersion(1).setSchemaId(1).setSchemaVersion(1)
            .setRequired(true).setSourceRole(1).setWindowId(1).setBudgetId(1).build();
        return new Round.Slot(item, n == 1 ? Round.Lane.IO : Round.Lane.CPU, 8,
            dep == 0 ? Collections.emptySet() : Collections.singleton(dep), read);
    }
    static Round round(List<Round.Slot> slots, long ms) {
        List<PlanItem> items = new ArrayList<>();
        for (Round.Slot s : slots) items.add(s.local);
        return new Round(PLAN,PLAN,slots,items,System::nanoTime,System.nanoTime(),TimeUnit.MILLISECONDS.toNanos(ms));
    }

    @Test public void rejectsAuthorityChangesAndCyclesBeforeReading() {
        AtomicInteger reads = new AtomicInteger();
        Round.Slot one = slot(1,2,() -> new byte[]{(byte)reads.incrementAndGet()});
        Round.Slot two = slot(2,1,one.sample);
        assertThrows(IllegalArgumentException.class, () -> round(Arrays.asList(one,two),1000));
        assertThrows(IllegalArgumentException.class, () -> round(Collections.singletonList(one),1000));
        assertThrows(IllegalArgumentException.class, () -> new Round(PLAN,PLAN.toBuilder().setConfigVersion(2).build(),
            Arrays.asList(one,two), Collections.singletonList(one.local),System::nanoTime,0,1));
        assertThrows(SecurityException.class, () -> new Round(PLAN,PLAN,Collections.singletonList(one),
            Collections.singletonList(one.local.toBuilder().setTargetSetId(2).build()),System::nanoTime,0,1));
        assertEquals(0,reads.get());
    }

    @Test public void freshRoundPerSubjectAndListenerRelease() throws Exception {
        AtomicLong now = new AtomicLong();
        AtomicInteger reads = new AtomicInteger(), cleaned = new AtomicInteger();
        Round.Slot one = slot(1,0,() -> new byte[]{(byte)reads.incrementAndGet()});
        Round.Slot two = slot(2,1,() -> new byte[]{9});
        for (int i=1; i<=2; i++) {
            Round r = new Round(PLAN, PLAN, Arrays.asList(one,two), Arrays.asList(two.local,one.local),
                now::get,now.get(),10);
            r.onClose(cleaned::incrementAndGet);
            assertEquals(9,r.read(2)[0]);
            r.read(1)[0] = 0;
            assertEquals(i,r.read(1)[0]);
            assertThrows(SecurityException.class, () -> r.read(3));
            now.addAndGet(10);
            assertFalse(r.deliver(() -> fail()));
            assertThrows(TimeoutException.class, () -> r.read(1));
            r.close();
            r.close();
            assertEquals(i,cleaned.get());
        }
    }
}
