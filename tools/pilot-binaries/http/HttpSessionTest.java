package com.detectany.demo;

import com.detectany.protocol.AndroidFullV1;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.Contract;
import com.detectany.protocol.v1.*;
import com.detectany.sdk.FullCollectorSdk;
import com.google.protobuf.ByteString;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.*;
import static com.detectany.fixture.SyntheticFullSamples.*;
import static com.detectany.protocol.v1.EvaluationStatus.*;
import static org.junit.Assert.*;

/** Only synthetic observations are available to this isolated client. */
public class HttpSessionTest {
    private static final int CONFIG = 47;
    private final SecureRandom random = new SecureRandom();
    private Process process;
    private LocalSharkClient client;

    @Before public void start() throws IOException {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String libs = Path.of("../host/build/install/pilot-host/lib/*").toAbsolutePath().toString();
        Process child = new ProcessBuilder(java, "-cp", libs, "com.detectany.demo.HttpHost")
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        process = child;
        CompletableFuture.delayedExecutor(20, TimeUnit.SECONDS)
            .execute(() -> { if (child.isAlive()) child.destroyForcibly(); });
        byte[] secret = new byte[32];
        random.nextBytes(secret);
        child.getOutputStream().write(secret);
        child.getOutputStream().flush();
        int port = new DataInputStream(child.getInputStream()).readInt();
        client = new LocalSharkClient(port, secret);
        Arrays.fill(secret, (byte) 0);
    }

    @After public void stop() throws Exception {
        if (process == null) return;
        try {
            process.getOutputStream().close();
            assertTrue(process.waitFor(5, TimeUnit.SECONDS));
            assertEquals(0, process.exitValue());
        } finally {
            if (process.isAlive()) process.destroyForcibly();
            process = null;
        }
    }

    private SessionRequest request(int scenario) {
        byte[] id = new byte[16];
        random.nextBytes(id);
        return SessionRequest.newBuilder().setMajor(1).setMinor(0)
            .setRequestId(ByteString.copyFrom(id)).setPlatform(AndroidFullV1.PLATFORM)
            .setScenarioId(scenario).build();
    }

    @Test public void fullPlanAndGap() throws Exception {
        for (boolean omit : new boolean[]{false, true}) {
            SessionRequest open = request(AndroidFullV1.SCENARIO);
            var round = client.open(open, AndroidFullV1.plan(CONFIG), AndroidFullV1.ITEMS);
            var retry = client.open(open, AndroidFullV1.plan(CONFIG), AndroidFullV1.ITEMS);
            assertArrayEquals(round.response, retry.response);
            var readers = new EnumMap<Slot, FullCollectorSdk.Reader>(Slot.class);
            var reads = new AtomicInteger();
            samples(guard().build()).forEach((slot, raw) -> {
                if (!omit || slot != Slot.GUARD) readers.put(slot, () -> {
                    reads.incrementAndGet();
                    return new FullCollectorSdk.Snapshot(raw);
                });
            });
            try (var sdk = new FullCollectorSdk(CONFIG, readers)) {
                var collected = sdk.collect(round.id, round.grant, round.response, System.currentTimeMillis());
                assertEquals(FullCollectorSdk.Status.OK, collected.getStatus());
                byte[] bytes = collected.getRequest().toByteArray();
                assertEquals(FullCollectorSdk.Status.DUPLICATE,
                    sdk.collect(round.id, round.grant, round.response, System.currentTimeMillis()).getStatus());
                assertEquals(readers.size(), reads.get());
                var wrong = EvaluationRequest.parseFrom(bytes).toBuilder().clearChallenge().build();
                assertEquals(INVALID, client.submit(round, wrong.toByteArray()).getStatus());
                var result = client.submit(round, bytes);
                assertEquals(result, client.submit(round, bytes));
                assertEquals(omit ? EVALUATION_PARTIAL : EVALUATED, result.getStatus());
                assertEquals(omit ? 1 : 0, result.getCoverage().getRequiredIncomplete());
                assertEquals(readers.size(), result.getCoverage().getRequiredOk());
                assertTrue(result.hasRisk());
                assertEquals(!omit, result.getRisk().hasRating());
                if (!omit) assertEquals(Rating.LOW, result.getRisk().getRating());
            }
        }
    }

    @Test public void quickBindingAndDisconnection() throws Exception {
        var open = request(1);
        var round = client.open(open, AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS);
        var frame = SyntheticQuick.partialQuick(round.id, round.grant).toByteArray();
        var result = client.submit(round, frame);
        assertEquals(EVALUATION_PARTIAL, result.getStatus());
        assertEquals(1, result.getCoverage().getRequiredOk());
        assertFalse(result.getRisk().hasRating());
        var other = client.open(request(1), AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS);
        assertEquals(INVALID, client.submit(other, frame).getStatus());
        stop();
        assertThrows(IOException.class, () -> client.submit(round, frame));
    }

    @Test public void unexpectedPlanOrScopeFailsBeforeCollection() {
        var open = request(AndroidFullV1.SCENARIO);
        assertThrows(Contract.Rejection.class,
            () -> client.open(open, AndroidFullV1.plan(CONFIG + 1), AndroidFullV1.ITEMS));
        assertThrows(IOException.class, () -> client.open(request(999), AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS));
    }
}
