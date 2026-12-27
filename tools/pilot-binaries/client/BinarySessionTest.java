package com.detectany.demo;

import com.detectany.protocol.AndroidFullV1;
import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.Limits;
import com.detectany.protocol.Wire;
import com.detectany.protocol.platformtrial.Baseline;
import com.detectany.protocol.v1.*;
import com.detectany.sdk.FullCollectorSdk;
import com.google.protobuf.ByteString;
import java.io.*;
import java.nio.file.Path;
import java.util.EnumMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import static com.detectany.fixture.SyntheticFullSamples.*;
import static com.detectany.protocol.v1.EvaluationStatus.*;
import static org.junit.Assert.*;

/** Local JVM unit test of the delivered AAR. Synthetic bytes only, never device readers. */
public class BinarySessionTest {
    private static final ByteString KEY = ByteString.copyFrom(new byte[16]);
    private static final int CONFIG = 47;

    private static class Peer implements AutoCloseable {
        final Process process;
        final DataInputStream in;
        final DataOutputStream out;

        Peer() throws IOException {
            var executable = Path.of(System.getProperty("java.home"), "bin", "java").toString();
            var libs = Path.of("../host/build/install/pilot-host/lib/*").toAbsolutePath().toString();
            process = new ProcessBuilder(executable, "-cp", libs, "com.detectany.demo.OfflineHost")
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
            in = new DataInputStream(process.getInputStream());
            out = new DataOutputStream(process.getOutputStream());
            java.util.concurrent.CompletableFuture.delayedExecutor(20, TimeUnit.SECONDS)
                .execute(() -> { if (process.isAlive()) process.destroyForcibly(); });
        }

        void send(byte[] bytes) throws IOException {
            out.writeInt(bytes.length);
            out.write(bytes);
            out.flush();
        }

        ByteString binding(int length) throws IOException {
            byte[] data = new byte[length];
            in.readFully(data);
            return ByteString.copyFrom(data);
        }

        byte[] receive() throws IOException {
            int size = in.readInt();
            assertTrue(size > 0 && size <= Limits.PILOT.frame);
            return binding(size).toByteArray();
        }

        EvaluationResponse submit(byte[] bytes, SessionGrant grant) throws IOException {
            send(bytes);
            return Wire.response(receive(), false, Limits.PILOT, KEY, grant);
        }

        @Override public void close() throws IOException {
            try {
                if (process.isAlive()) process.destroyForcibly();
            } finally {
                try { in.close(); } finally { out.close(); }
            }
        }
    }

    private static void exercise(Slot omitted, Baseline baseline) throws Exception {
        var snapshots = samples(guard().setSignature(baseline).build());
        var readers = new EnumMap<Slot, FullCollectorSdk.Reader>(Slot.class);
        var reads = new AtomicInteger();
        snapshots.forEach((slot, bytes) -> {
            if (slot != omitted) readers.put(slot, () -> {
                reads.incrementAndGet();
                return new FullCollectorSdk.Snapshot(bytes);
            });
        });
        try (var peer = new Peer(); var sdk = new FullCollectorSdk(CONFIG, readers)) {
            peer.send(SessionRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(KEY)
                .setPlatform(AndroidFullV1.PLATFORM).setScenarioId(AndroidFullV1.SCENARIO).build().toByteArray());
            var grant = SessionGrant.newBuilder().setSessionId(peer.binding(16)).setScanId(peer.binding(16))
                .setChallenge(peer.binding(32)).setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(10000)
                .setPlan(AndroidFullV1.plan(CONFIG)).addAllItems(AndroidFullV1.ITEMS).build();
            byte[] response = peer.receive();
            var wrong = grant.toBuilder().setPlan(AndroidFullV1.plan(CONFIG + 1)).build();
            assertEquals(FullCollectorSdk.Status.REJECTED, sdk.collect(KEY, wrong, response, 1).getStatus());
            assertEquals(0, reads.get());
            var result = sdk.collect(KEY, grant, response, 1);
            assertEquals(FullCollectorSdk.Status.OK, result.getStatus());
            byte[] request = result.getRequest().toByteArray();
            assertEquals(FullCollectorSdk.Status.DUPLICATE, sdk.collect(KEY, grant, response, 1).getStatus());
            assertEquals(readers.size(), reads.get());

            // Only mutate our locally generated request. An invalid challenge must not claim the session.
            var local = EvaluationRequest.parseFrom(request);
            var invalid = local.toBuilder().setChallenge(ByteString.EMPTY).build();
            assertEquals(INVALID, peer.submit(invalid.toByteArray(), grant).getStatus());
            var decision = peer.submit(request, grant);
            assertEquals(decision, peer.submit(request, grant));
            assertEquals(grant.getItemsCount(), decision.getCoverage().getRequiredTotal());
            assertEquals(omitted == null ? 0 : 1, decision.getCoverage().getRequiredIncomplete());
            assertEquals(baseline == Baseline.BASELINE_UNAVAILABLE ? 1 : 0, decision.getCoverage().getRequiredLimited());
            assertTrue(decision.hasRisk());
            if (omitted != null || baseline == Baseline.BASELINE_UNAVAILABLE) {
                assertEquals(EVALUATION_PARTIAL, decision.getStatus());
                assertFalse(decision.getRisk().hasRating());
            } else {
                assertEquals(EVALUATED, decision.getStatus());
                assertEquals(grant.getItemsCount(), decision.getCoverage().getRequiredOk());
                if (baseline == Baseline.BASELINE_DIFFERENT) {
                    assertTrue(decision.getRisk().getConclusive());
                    assertTrue(decision.getRisk().getScore() > 0);
                } else {
                    assertEquals(0, decision.getRisk().getScore());
                    assertEquals(Rating.LOW, decision.getRisk().getRating());
                }
            }
            var envelope = CollectionEnvelope.parseFrom(local.getEnvelope());
            var changed = envelope.toBuilder().setBlocks(0, envelope.getBlocks(1))
                .setBlocks(1, envelope.getBlocks(0)).build();
            var reordered = local.toBuilder().setEnvelope(changed.toByteString()).build();
            assertEquals(CONFLICT, peer.submit(reordered.toByteArray(), grant).getStatus());
            assertTrue(peer.process.waitFor(5, TimeUnit.SECONDS));
            assertEquals(0, peer.process.exitValue());
        }
    }

    @Test public void allSources() throws Exception { exercise(null, Baseline.BASELINE_EQUAL); }
    @Test public void missingSource() throws Exception { exercise(Slot.GUARD, Baseline.BASELINE_EQUAL); }
    @Test public void unavailableReference() throws Exception { exercise(null, Baseline.BASELINE_UNAVAILABLE); }
    @Test public void mismatchIsConclusive() throws Exception { exercise(null, Baseline.BASELINE_DIFFERENT); }

    @Test public void quickPartialKeepsCoverageAcrossProcesses() throws Exception {
        try (var peer = new Peer()) {
            peer.send(SessionRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(KEY)
                .setPlatform(AndroidQuickV1.PLATFORM).setScenarioId(1).build().toByteArray());
            var grant = SessionGrant.newBuilder().setSessionId(peer.binding(16)).setScanId(peer.binding(16))
                .setChallenge(peer.binding(32)).setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(10000)
                .setPlan(AndroidQuickV1.VERSION).addAllItems(AndroidQuickV1.ITEMS).build();
            assertTrue(Wire.grant(peer.receive(), false, Limits.PILOT, KEY, grant).hasGrant());

            var request = SyntheticQuick.partialQuick(KEY, grant);
            var invalid = request.toBuilder().clearChallenge().build();
            assertEquals(INVALID, peer.submit(invalid.toByteArray(), grant).getStatus());
            var result = peer.submit(request.toByteArray(), grant);
            assertEquals(EVALUATION_PARTIAL, result.getStatus());
            assertEquals(1, result.getCoverage().getRequiredOk());
            assertEquals(grant.getItemsCount() - 1, result.getCoverage().getRequiredIncomplete());
            assertTrue(result.hasRisk());
            assertFalse(result.getRisk().hasRating());
            assertEquals(result, peer.submit(request.toByteArray(), grant));
            var frame = CollectionEnvelope.parseFrom(request.getEnvelope());
            var changed = frame.toBuilder().setBlocks(0,
                frame.getBlocks(0).toBuilder().setStatus(ExecutionStatus.FAILED)).build();
            var conflict = request.toBuilder().setEnvelope(changed.toByteString()).build();
            assertEquals(CONFLICT, peer.submit(conflict.toByteArray(), grant).getStatus());
            assertTrue(peer.process.waitFor(5, TimeUnit.SECONDS));
            assertEquals(0, peer.process.exitValue());
        }
    }

    @Test public void invalidLengthsFailBeforeBodyRead() throws Exception {
        for (int size : new int[] {-1, 0, Limits.PILOT.frame + 1, Integer.MAX_VALUE}) {
            try (var peer = new Peer()) {
                peer.out.writeInt(size);
                peer.out.flush();
                assertTrue(peer.process.waitFor(5, TimeUnit.SECONDS));
                assertEquals(2, peer.process.exitValue());
                assertEquals(-1, peer.in.read());
            }
        }
    }
}
