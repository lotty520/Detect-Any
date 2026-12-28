package com.detectany.online;

import androidx.test.platform.app.InstrumentationRegistry;
import com.detectany.fixture.OnlineFullSample;
import com.detectany.fixture.OnlineSample;
import com.detectany.protocol.CollectionDecoder;
import java.io.DataInputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.Test;
import static org.junit.Assert.*;

/** Isolated test APK. The only reader returns a fixed, synthetic frame. */
public final class OnlineDeviceTest {
    private static OnlineTransport origin(String key) {
        String port = InstrumentationRegistry.getArguments().getString(key);
        return new OnlineTransport("127.0.0.1",Integer.parseInt(port));
    }

    @Test public void syntheticOnly() throws Exception {
        var context = InstrumentationRegistry.getInstrumentation().getContext();
        byte[] quick = new byte[64], full = new byte[64];
        try (var input = new DataInputStream(context.openFileInput("fixture"))) {
            input.readFully(quick);
            input.readFully(full);
            assertEquals(-1,input.read());
        } finally {
            context.deleteFile("fixture");
        }
        var receipts = new LinkedBlockingQueue<OnlineSdk.Receipt>();
        var sample = OnlineSample.gap(OnlineSample.frame(true),3).toByteArray();
        var reader = new OnlineSdk.Reader() {
            public byte[] collect(long start, long budget) { return sample; }
            public void close() {}
        };
        try (var sdk = new OnlineSdk(origin("quick"),"integrity",(p,t) -> true,
                (p,t) -> new String(quick,StandardCharsets.US_ASCII),Runnable::run,reader)) {
            sdk.collectAndSubmit(OnlineSdk.Tier.L1,receipts::add);
            var result = receipts.poll(7,TimeUnit.SECONDS);
            assertNotNull(result);
            assertEquals(result.reason.name(), OnlineSdk.Delivery.ACCEPTED,result.delivery);
            assertEquals(OnlineSdk.Decision.DECIDED, result.result.decision);
            assertEquals(14, result.result.risk.score);
            assertEquals(2, result.result.outputVersion);
            assertEquals(java.util.Collections.singletonList(OnlineSdk.RiskCategory.INSTRUMENTATION),
                result.result.risk.categories);
            assertNull(result.result.risk.rating);
            assertEquals(OnlineSdk.PolicyCoverage.INCOMPLETE, result.result.policyCoverage);
            assertEquals(3,result.coverage.complete);
            assertEquals(1,result.coverage.unconfigured);
            assertEquals(result.totalUs,result.preflightUs + result.collectUs + result.encodeUs
                + result.prepareUs + result.transportUs);
            sdk.collectAndSubmit(OnlineSdk.Tier.L2,receipts::add);
            var disabled = receipts.poll(1,TimeUnit.SECONDS);
            assertNotNull(disabled);
            assertEquals(OnlineSdk.Delivery.NOT_SENT,disabled.delivery);
            assertEquals(OnlineSdk.Reason.UNSUPPORTED,disabled.reason);
            System.out.println("Synthetic L1 totalUs=" + result.totalUs + " transportUs=" + result.transportUs);
        }
        // The public L2 entry is still closed. Exercise only the approved synthetic transport.
        var transport = origin("full");
        var bytes = OnlineFullSample.frame(true,false).toByteArray();
        assertEquals(12,CollectionDecoder.onlineFull(bytes).envelope.getBlocksCount());
        var wrongScope = transport.new Submission(new String(quick,StandardCharsets.US_ASCII),bytes);
        assertEquals(OnlineTransport.Delivery.REJECTED,wrongScope.execute(TimeUnit.SECONDS.toNanos(5)));
        assertEquals(401,wrongScope.httpStatus());
        var call = transport.new Submission(new String(full,StandardCharsets.US_ASCII),bytes);
        assertEquals(OnlineTransport.Delivery.ACCEPTED,call.execute(TimeUnit.SECONDS.toNanos(5)));
        assertEquals(200,call.httpStatus());
        assertFalse(call.summary().contains("riskCodes"));
        assertTrue(call.summary().contains("\"categories\":[]"));
        assertTrue(receipts.isEmpty());
    }
}
