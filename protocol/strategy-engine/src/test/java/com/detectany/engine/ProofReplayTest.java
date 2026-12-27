package com.detectany.engine;

import java.util.*;
import java.util.concurrent.*;
import org.junit.Test;
import static org.junit.Assert.*;

/** Only synthetic inputs. Real proof verification is outside the quick pilot. */
public class ProofReplayTest {
    enum State { EMPTY, FAILED, TIMEOUT, UNSUPPORTED, VERIFIED_CONTRADICTION }
    private State observe(Callable<State> operation) throws InterruptedException {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        Future<State> future = pool.submit(operation);
        try {
            State state = future.get(500, TimeUnit.MILLISECONDS);
            return state == null ? State.EMPTY : state;
        } catch (ExecutionException e) {
            return State.FAILED;
        } catch (TimeoutException e) {
            future.cancel(true);
            return State.TIMEOUT;
        } finally {
            pool.shutdownNow();
            assertTrue(pool.awaitTermination(2, TimeUnit.SECONDS));
        }
    }

    @Test public void onlyVerifiedContradictionReceivesCredit() throws Exception {
        List<State> observations = Arrays.asList(observe(() -> null), observe(() -> { throw new Exception(); }),
            observe(() -> { new CountDownLatch(1).await(); return null; }),
            observe(() -> State.UNSUPPORTED), observe(() -> State.VERIFIED_CONTRADICTION));
        assertEquals(Arrays.asList(State.values()), observations);
        for (State state : observations) {
            boolean valid = state == State.VERIFIED_CONTRADICTION;
            List<Evidence> trace = valid ? Collections.singletonList(new Evidence(13,"fixture.verified",
                "A","ATTESTATION_SPOOF",null,106,Collections.singletonList(1L))) : Collections.emptyList();
            DecisionResult result = Scoring.decide(new byte[16],valid ? AcceptedFacts.Coverage.COMPLETE :
                AcceptedFacts.Coverage.INCOMPLETE, valid, trace);
            assertEquals(valid ? Integer.valueOf(50) : null, result.score);
            assertEquals(valid,result.riskCodes.contains(106));
            assertTrue(result.bonuses.isEmpty());
        }
    }
}
