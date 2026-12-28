package com.detectany.candidate;

import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import androidx.test.platform.app.InstrumentationRegistry;
import com.detectany.fixture.OnlineFullSample;
import com.detectany.fixture.OnlineSample;
import com.detectany.online.OnlineSdk;
import com.detectany.online.OnlineSdk.Tier;
import com.detectany.protocol.CollectionDecoder;
import java.io.DataInputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import static org.junit.Assert.*;

/** Only synthetic frames cross USB. The launcher pins each release binary and wire dependency. */
public final class CandidateTest {
    private static int port(Tier tier) {
        return Integer.parseInt(InstrumentationRegistry.getArguments().getString(tier == Tier.L1 ? "quick" : "full"));
    }

    private static void publicGates() throws Exception {
        var receipts = new LinkedBlockingQueue<OnlineSdk.Receipt>();
        var credentials = new AtomicInteger();
        try (var sdk = new OnlineSdk("127.0.0.1", port(Tier.L1), "integrity", (p,t) -> t == Tier.L2,
                (p,t) -> { credentials.incrementAndGet(); return null; }, Runnable::run)) {
            for (Tier tier : Tier.values()) {
                sdk.collectAndSubmit(tier, receipts::add);
                var receipt = receipts.poll(2, TimeUnit.SECONDS);
                assertNotNull(receipt);
                assertEquals(OnlineSdk.Delivery.NOT_SENT, receipt.delivery);
                assertEquals(tier == Tier.L1 ? OnlineSdk.Reason.UNAUTHORIZED : OnlineSdk.Reason.UNSUPPORTED,
                    receipt.reason);
                assertNull(receipt.result);
            }
        }
        assertEquals(0, credentials.get());
        assertTrue(receipts.isEmpty());
    }

    private static void stoppedClient() throws Exception {
        var receipts = new LinkedBlockingQueue<OnlineSdk.Receipt>();
        var accesses = new AtomicInteger();
        var sdk = new OnlineSdk("127.0.0.1", port(Tier.L1), "integrity",
            (p,t) -> { accesses.incrementAndGet(); return false; },
            (p,t) -> { accesses.incrementAndGet(); return null; }, Runnable::run);
        sdk.close();
        sdk.close();
        for (Tier tier : Tier.values()) {
            sdk.collectAndSubmit(tier, receipts::add);
            var receipt = receipts.poll(2, TimeUnit.SECONDS);
            assertNotNull(receipt);
            assertEquals(OnlineSdk.Delivery.NOT_SENT, receipt.delivery);
            assertEquals(OnlineSdk.Reason.CLOSED, receipt.reason);
            assertNull(receipt.coverage);
            assertNull(receipt.result);
        }
        assertEquals(0, accesses.get());
        assertTrue(receipts.isEmpty());
    }

    // RC2 and RC3 R8 mapping: a.e = OnlineTransport, a.d = Submission, d/e = HTTP status/summary,
    // com.detectany.online.d.a = SummaryDecoder.decode. No private reader or SDK source copy.
    private static void submit(Tier tier, byte[] frame, String token, boolean wrongScope) {
        boolean quick = tier == Tier.L1;
        var decoded = quick ? CollectionDecoder.onlineQuick(frame) : CollectionDecoder.onlineFull(frame);
        var coverage = new OnlineSdk.Coverage(decoded, tier);
        var call = new a.d(new a.e("127.0.0.1", port(tier)), token, decoded.envelope.toByteArray());
        long start = System.nanoTime();
        call.a(TimeUnit.SECONDS.toNanos(5));
        long transportUs = (System.nanoTime() - start) / 1000;
        if (wrongScope) {
            assertEquals(401, call.d);
            assertNull(call.e);
            return;
        }
        assertEquals(200, call.d);
        assertNotNull(call.e);
        assertFalse(call.e.contains("riskCodes"));
        var result = com.detectany.online.d.a(call.e, decoded.envelope.getScanId().toByteArray(), tier, coverage);
        SummaryContract.check(result, call.e);
        assertEquals(tier, result.tier);
        assertEquals(OnlineSdk.Decision.DECIDED, result.decision);
        assertEquals(OnlineSdk.PolicyCoverage.INCOMPLETE, result.policyCoverage);
        assertEquals(quick ? 14 : 0, result.risk.score);
        assertFalse(result.risk.conclusive);
        assertNull(result.risk.rating);
        assertEquals(quick ? 4 : 12, result.coverage.planned);
        assertEquals(quick ? 3 : 1, result.coverage.complete);
        assertEquals(quick ? 0 : 1, result.coverage.partial);
        assertEquals(quick ? 1 : 10, result.coverage.unconfigured);
        var status = new Bundle();
        status.putString("stream", SummaryContract.VERSION + " " + tier + " bytes=" + frame.length
            + " transportUs=" + transportUs + "\n");
        InstrumentationRegistry.getInstrumentation().sendStatus(2, status);
    }

    @Test public void syntheticOnly() throws Exception {
        String nonce = InstrumentationRegistry.getArguments().getString("nonce");
        assertTrue(nonce.matches("[0-9a-f]{32}"));
        var automation = InstrumentationRegistry.getInstrumentation().getUiAutomation();
        byte[] quick = new byte[64], full = new byte[64];
        try (var input = new DataInputStream(new ParcelFileDescriptor.AutoCloseInputStream(
                automation.executeShellCommand("cat /data/local/tmp/da-" + nonce + "/fixture")))) {
            input.readFully(quick);
            input.readFully(full);
            assertEquals(-1, input.read());
        }
        publicGates();
        String token = new String(quick, StandardCharsets.US_ASCII);
        submit(Tier.L1, OnlineSample.gap(OnlineSample.frame(true), 3).toByteArray(), token, false);
        byte[] frame = OnlineFullSample.frame(true, false).toByteArray();
        submit(Tier.L2, frame, token, true);
        submit(Tier.L2, frame, new String(full, StandardCharsets.US_ASCII), false);
        stoppedClient();
    }
}
