package com.detectany.candidate;

import android.os.Bundle;
import androidx.test.platform.app.InstrumentationRegistry;
import com.detectany.online.OnlineSdk;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import static org.junit.Assert.*;

/** Explicit USB test only. No raw reader, recording, or logging of application results. */
public final class LocalL1Test {
    @Test public void approvedLocalRound() throws Exception {
        try (var batch = new UsbBatch("local-l1")) {
            var checks = new AtomicInteger();
            var credentials = new AtomicInteger();
            var results = new LinkedBlockingQueue<OnlineSdk.Receipt>();
            try (var sdk = new OnlineSdk("127.0.0.1", batch.port, "integrity",
                    (p,t) -> p.equals("integrity") && t == OnlineSdk.Tier.L1 && checks.incrementAndGet() <= 2,
                    (p,t) -> credentials.getAndIncrement() < batch.size()
                        ? batch.token(credentials.get() - 1) : null, Runnable::run)) {
                for (int i = 0; i < batch.size(); i++) {
                    checks.set(0);
                    sdk.collectAndSubmit(OnlineSdk.Tier.L1, results::add);
                    var receipt = results.poll(7, TimeUnit.SECONDS);
                    assertNotNull(receipt);
                    assertTrue(results.isEmpty());
                    if (receipt.reason != OnlineSdk.Reason.OK && batch.size() > 1) {
                        var status = new Bundle();
                        status.putString("stream", "RC3 L1 failure=" + receipt.reason.name() + "\n");
                        InstrumentationRegistry.getInstrumentation().sendStatus(2, status);
                        // A missing credential must not shift the next row onto an earlier token.
                        credentials.set(i + 1);
                        continue;
                    }
                    assertEquals(2, checks.get());
                    assertEquals(i + 1, credentials.get());
                    checkReceipt(receipt);
                }
            }
            assertTrue(results.isEmpty());
        }
    }

    private static void checkReceipt(OnlineSdk.Receipt receipt) {
        assertEquals(OnlineSdk.Reason.OK, receipt.reason);
        assertEquals(OnlineSdk.Delivery.ACCEPTED, receipt.delivery);
        var result = receipt.result;
        assertNotNull(result);
        assertEquals(2, result.outputVersion);
        assertTrue(result.tier == OnlineSdk.Tier.L1 && result.scanId.matches("[a-f0-9]{32}"));
        assertTrue(result.decision == OnlineSdk.Decision.DECIDED && result.risk != null);
        assertTrue(result.risk.score >= 0 && result.risk.score <= 100 && result.risk.categories != null);
        var coverage = result.coverage;
        assertSame(receipt.coverage, coverage);
        assertEquals(4, coverage.planned);
        assertEquals(4, coverage.complete + coverage.partial + coverage.unavailable
            + coverage.restricted + coverage.unconfigured);
        assertEquals(receipt.totalUs, receipt.preflightUs + receipt.collectUs + receipt.encodeUs
            + receipt.prepareUs + receipt.transportUs);
        var status = new Bundle();
        status.putString("stream", "RC3 L1 coverage=" + coverage.complete + "," + coverage.partial + ","
            + coverage.restricted + "," + coverage.unavailable + "," + coverage.unconfigured
            + " us=" + receipt.preflightUs + "," + receipt.collectUs + "," + receipt.encodeUs
            + "," + receipt.prepareUs + "," + receipt.transportUs + "," + receipt.totalUs
            + "," + receipt.callbackQueueUs + "\n");
        InstrumentationRegistry.getInstrumentation().sendStatus(2, status);
    }
}
