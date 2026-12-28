package com.detectany.collector;

import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.collector.BoundedRunner.State.*;

public class BlockRoundTest {
    private static final List<PlanItem> items = AndroidQuickV1.ITEMS;
    private static final PlanRef plan = AndroidQuickV1.VERSION;
    private static final PlanItem first = items.get(0);
    private static final List<PlanItem> group = items.subList(1, 4);

    private static ObservationBlock block(PlanItem item) {
        return ObservationBlock.newBuilder().setItemId(item.getItemId()).setCollectorId(item.getCollectorId())
            .setCapabilityId(item.getCapabilityId()).setImplementationVersion(item.getImplementationVersion())
            .setSchemaId(item.getSchemaId()).setSchemaVersion(item.getSchemaVersion()).build();
    }

    private static Round.Slot slot(List<PlanItem> members, Callable<List<ObservationBlock>> task) {
        return Round.Slot.blocks(members, Round.Lane.IO, 4096, Collections.emptySet(), task);
    }

    private static Round round(Round.Slot s, List<PlanItem> requested) {
        return new Round(plan, plan, Collections.singletonList(s), requested, System::nanoTime,
            System.nanoTime(), TimeUnit.SECONDS.toNanos(3));
    }

    @Test public void blockIdentityOwnershipAndBounds() throws Exception {
        ObservationBlock header = block(first);
        int length = 4096 - header.getSerializedSize() - 3;
        ObservationBlock exact = header.toBuilder().setPayload(ByteString.copyFrom(new byte[length])).build();
        assertEquals(4096, exact.getSerializedSize());
        List<PlanItem> one = Collections.singletonList(first);
        List<ObservationBlock> mutable = new ArrayList<>(Collections.singletonList(exact));
        AtomicInteger calls = new AtomicInteger();
        try (BoundedRunner runner = new BoundedRunner()) {
            Round r = round(slot(one, () -> { calls.incrementAndGet(); return mutable; }), one);
            assertSame(exact, r.readValue(11).blocks.get(0));
            BoundedRunner.Result result = runner.run(r).get(11);
            mutable.clear();
            assertEquals(1, calls.get());
            assertSame(exact, result.blocks().get(0));
            assertNull(result.bytes());
            assertThrows(UnsupportedOperationException.class, () -> result.blocks().clear());
            assertThrows(TimeoutException.class, () -> r.readValue(11));
            for (ObservationBlock bad : Arrays.asList(
                    exact.toBuilder().setPayload(ByteString.copyFrom(new byte[length + 1])).build(),
                    header.toBuilder().setItemId(12).build(), header.toBuilder().setSchemaId(2).build(),
                    header.toBuilder().setCapabilityId(2).build(), header.toBuilder().setCollectorId(3).build(),
                    header.toBuilder().setImplementationVersion(3).build(), header.toBuilder().setSchemaVersion(2).build())) {
                Round.Slot task = slot(one, () -> Collections.singletonList(bad));
                assertEquals(FAILED, runner.run(round(task, one)).get(11).state);
            }
        }
    }

    @Test public void groupRequiresEveryAuthorizedMemberExactlyOnce() {
        AtomicInteger calls = new AtomicInteger();
        Round.Slot s = slot(group, () -> { calls.incrementAndGet(); return Collections.emptyList(); });
        assertThrows(SecurityException.class, () -> round(s, group.subList(0,2)));
        assertThrows(SecurityException.class, () -> round(s, Arrays.asList(group.get(0),group.get(0))));
        assertThrows(SecurityException.class, () -> round(s, items));
        assertThrows(SecurityException.class, () -> round(s, Arrays.asList(group.get(1),group.get(2),
            group.get(0).toBuilder().setTargetSetId(99).build())));
        assertEquals(0, calls.get());
    }

    @Test public void lateGroupIsDiscardedAndNextRoundUsesItsOwnBlocks() throws Exception {
        AtomicLong now = new AtomicLong();
        CountDownLatch release = new CountDownLatch(1), returned = new CountDownLatch(1);
        List<ObservationBlock> fresh = new ArrayList<>();
        for (PlanItem p : group) fresh.add(block(p));
        Round.Slot stuck = slot(group, () -> {
            now.set(100);
            while (release.getCount() != 0) {
                try { release.await(); } catch (InterruptedException ignored) { /* blocked native read */ }
            }
            returned.countDown();
            return Arrays.asList(block(group.get(0)), block(group.get(1)), block(group.get(2)));
        });
        Round old = new Round(plan, plan, Collections.singletonList(stuck), group, now::get, 0, 100);
        try (BoundedRunner runner = new BoundedRunner()) {
            BoundedRunner.Result timeout = runner.run(old).get(12);
            assertEquals(TIMEOUT, timeout.state);
            assertNull(timeout.blocks());
            release.countDown();
            assertTrue(returned.await(2, TimeUnit.SECONDS));
            assertFalse(old.deliver(() -> fail()));
            assertThrows(TimeoutException.class, () -> old.readValue(12));
            BoundedRunner.Result next = runner.run(round(slot(group, () -> fresh), group)).get(12);
            for (int i = 0; i < group.size(); i++) assertSame(fresh.get(i), next.blocks().get(i));
        } finally {
            release.countDown();
        }
    }

    @Test public void malformedMemberInvalidatesGroupAndRecoveryUsesFreshValues() throws Exception {
        List<ObservationBlock> values = new ArrayList<>();
        for (PlanItem p : group) values.add(block(p));
        List<PlanItem> reverse = new ArrayList<>(group);
        Collections.reverse(reverse);
        try (BoundedRunner runner = new BoundedRunner()) {
            for (List<ObservationBlock> bad : Arrays.asList(values.subList(0, 2),
                    Arrays.asList(values.get(0), values.get(1), values.get(1)),
                    Arrays.asList(values.get(0), values.get(1),
                        values.get(2).toBuilder().setPayload(ByteString.copyFrom(new byte[4096])).build()))) {
                BoundedRunner.Result failed = runner.run(round(slot(group, () -> bad), reverse)).get(12);
                assertEquals(FAILED, failed.state);
                assertNull(failed.blocks());
            }
            assertEquals(values, runner.run(round(slot(group, () -> values), reverse)).get(12).blocks());
        }
    }
}
