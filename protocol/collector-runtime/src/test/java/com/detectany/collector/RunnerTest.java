package com.detectany.collector;

import java.util.*;
import java.util.concurrent.*;
import static com.detectany.collector.RoundTest.*;
import static com.detectany.collector.BoundedRunner.State.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class RunnerTest {
    @Test public void blockedLaneDoesNotDropOtherWork() throws Exception {
        try (BoundedRunner runner = new BoundedRunner()) {
            for (int n : new int[]{4,12,30,50,100}) {
                CountDownLatch release = new CountDownLatch(1);
                List<Round.Slot> plan = new ArrayList<>();
                plan.add(slot(1,0,() -> {
                    while (release.getCount() > 0) {
                        try { release.await(); } catch (InterruptedException ignored) { /* simulate a stuck native call */ }
                    }
                    return new byte[]{1};
                }));
                for (int i=2; i<=n; i++) plan.add(slot(i,0,() -> new byte[]{2}));
                try {
                    Map<Integer,BoundedRunner.Result> result = runner.run(round(plan,250));
                    assertEquals(n,result.size());
                    assertEquals(TIMEOUT,result.get(1).state);
                    for (int i=2; i<=n; i++) assertEquals(READY,result.get(i).state);
                } finally { release.countDown(); }
                plan.set(0,slot(1,0,() -> new byte[]{3}));
                assertEquals(3,runner.run(round(plan,2000)).get(1).bytes()[0]);
                assertTrue(runner.largest() <= 5);
            }
        }
    }

    @Test public void finiteCallersAndCancellation() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch entered = new CountDownLatch(2), release = new CountDownLatch(1);
        List<Round.Slot> plan = Collections.singletonList(slot(1,0,() -> {
            entered.countDown(); release.await(); return new byte[1];
        }));
        try (BoundedRunner runner = new BoundedRunner()) {
            Future<?> first = pool.submit(() -> runner.run(round(plan,3000)));
            Future<?> second = pool.submit(() -> runner.run(round(plan,3000)));
            assertTrue(entered.await(2,TimeUnit.SECONDS));
            assertEquals(BUSY,runner.run(round(plan,100)).get(1).state);
            first.cancel(true);
            release.countDown();
            second.get(2,TimeUnit.SECONDS);
            Map<Integer,BoundedRunner.Result> result = runner.run(round(Arrays.asList(
                slot(1,0,() -> new byte[9]),slot(2,1,() -> new byte[1])),1000));
            assertEquals(FAILED,result.get(1).state);
            assertEquals(DEPENDENCY,result.get(2).state);
        } finally { release.countDown(); pool.shutdownNow(); }
    }
}
