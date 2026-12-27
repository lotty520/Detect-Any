package com.detectany.demo;

import com.detectany.protocol.*;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.v1.*;
import com.detectany.sdk.FullCollectorSdk;
import com.detectany.transport.SharkTransport;
import com.google.protobuf.ByteString;
import java.io.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLPeerUnverifiedException;
import org.junit.*;
import static com.detectany.fixture.SyntheticFullSamples.*;
import static org.junit.Assert.*;

/** A real TLS peer and an isolated test trust store. No trust overrides in the transport. */
public class TlsSessionTest {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int CONFIG = 47;
    private static final String STORE = "javax.net.ssl.trustStore";
    private static final String originalStore = System.getProperty(STORE);
    private static final String originalPassword = System.getProperty(STORE + "Password");
    private static Process child;
    private static Path trust;
    private static String token;
    private static int port, errors, receiver;
    private static SharkTransport untrusted;

    @BeforeClass public static void start() throws Exception {
        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var libs = Path.of("../host/build/install/pilot-host/lib/*").toAbsolutePath().toString();
        child = new ProcessBuilder(java, "-cp", libs, "com.detectany.demo.TlsHost", "errors")
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        var process = child;
        CompletableFuture.delayedExecutor(30, TimeUnit.SECONDS)
            .execute(() -> { if (process.isAlive()) process.destroyForcibly(); });
        byte[] secret = new byte[32];
        RANDOM.nextBytes(secret);
        token = HexFormat.of().formatHex(secret);
        child.getOutputStream().write(secret);
        child.getOutputStream().flush();
        var input = new DataInputStream(child.getInputStream());
        port = input.readInt();
        int length = input.readInt();
        assertTrue(length > 0 && length < 4096);
        var cert = CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(input.readNBytes(length)));
        receiver = input.readInt();
        errors = input.readInt();
        untrusted = new SharkTransport("127.0.0.1", port, () -> token);
        KeyStore keys = KeyStore.getInstance(KeyStore.getDefaultType());
        keys.load(null, null);
        keys.setCertificateEntry("loopback", cert);
        trust = Files.createTempFile("pilot-test", ".p12");
        String password = UUID.randomUUID().toString();
        try (var out = Files.newOutputStream(trust)) { keys.store(out, password.toCharArray()); }
        System.setProperty(STORE, trust.toString());
        System.setProperty(STORE + "Password", password);
    }

    @AfterClass public static void stop() throws Exception {
        if (originalStore == null) System.clearProperty(STORE);
        else System.setProperty(STORE, originalStore);
        if (originalPassword == null) System.clearProperty(STORE + "Password");
        else System.setProperty(STORE + "Password", originalPassword);
        if (trust != null) Files.deleteIfExists(trust);
        if (child != null) {
            try {
                child.getOutputStream().close();
                assertTrue(child.waitFor(5, TimeUnit.SECONDS));
                assertEquals(0, child.exitValue());
            } finally {
                if (child.isAlive()) child.destroyForcibly();
            }
        }
    }

    private SessionRequest request(int scenario) {
        byte[] id = new byte[16];
        RANDOM.nextBytes(id);
        return SessionRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(ByteString.copyFrom(id))
            .setPlatform(AndroidFullV1.PLATFORM).setScenarioId(scenario).build();
    }

    private SharkTransport.Session quick(SharkTransport client) throws IOException {
        return client.open(request(1), AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS);
    }

    @Test public void requiresTrustedPeerAndCorrectName() {
        assertThrows(SSLException.class, () -> quick(untrusted));
        assertThrows(SSLPeerUnverifiedException.class,
            () -> quick(new SharkTransport("localhost", port, () -> token)));
    }

    @Test public void transportDoesNotFollowRedirectsRetryOrWaitForever() {
        var client = new SharkTransport("127.0.0.1", errors, () -> token);
        for (int status : List.of(307, 503))
            assertEquals("HTTP " + status, assertThrows(IOException.class, () -> quick(client)).getMessage());
        assertThrows(java.io.InterruptedIOException.class, () -> quick(client));
    }

    @Test public void partialQuickAndCredentialRotation() throws Exception {
        var current = new AtomicReference<>(token);
        var client = new SharkTransport("127.0.0.1", port, current::get);
        var session = quick(client);
        var frame = SyntheticQuick.partialQuick(session.requestId(), session.grant()).toByteString();
        var result = session.submit(frame);
        assertEquals(EvaluationStatus.EVALUATION_PARTIAL, result.getStatus());
        assertFalse(result.getRisk().hasRating());
        assertThrows(Contract.Rejection.class, () -> quick(client).submit(frame));
        current.set("revoked");
        assertEquals("HTTP 401", assertThrows(IOException.class, () -> session.submit(frame)).getMessage());
        current.set(token);
        assertEquals(result, session.submit(frame));
    }

    @Test public void singlePostQuickRequiresCompletePlanAndAuthorization() throws Exception {
        var current = new AtomicReference<>(token);
        var client = new SharkTransport("127.0.0.1", receiver, current::get);
        var id = request(1).getRequestId();
        var local = SessionGrant.newBuilder().setScanId(id).setPlan(AndroidQuickV1.VERSION).build();
        var data = CollectionEnvelope.parseFrom(SyntheticQuick.partialQuick(id, local).getEnvelope()).toBuilder();
        assertEquals("Unexpected receipt: HTTP 400", assertThrows(IOException.class,
            () -> client.sendCollection(data.build().toByteString())).getMessage());
        for (PlanItem item : AndroidQuickV1.ITEMS) {
            if (item.getCapabilityId() == AndroidQuickV1.PATH) continue;
            data.addBlocks(ObservationBlock.newBuilder().setItemId(item.getItemId()).setCollectorId(item.getCollectorId())
                .setCapabilityId(item.getCapabilityId()).setSchemaId(item.getSchemaId()).setSchemaVersion(1)
                .setImplementationVersion(1).setStatus(ExecutionStatus.NOT_CONFIGURED).setReason(Reason.UNCONFIGURED)
                .setCoverage(ItemCoverage.newBuilder().setPlanned(1).setAttempted(0).setResolved(0)
                    .setProgress(Progress.NOT_STARTED)));
        }
        var valid = data.build().toByteString();
        client.sendCollection(valid);
        current.set("invalid");
        assertEquals("Unexpected receipt: HTTP 401", assertThrows(IOException.class,
            () -> client.sendCollection(valid)).getMessage());
        current.set(token);
        assertEquals("HTTP 404", assertThrows(IOException.class, () -> quick(client)).getMessage());
        var legacy = new SharkTransport("127.0.0.1", port, current::get);
        assertEquals("Unexpected receipt: HTTP 404", assertThrows(IOException.class,
            () -> legacy.sendCollection(valid)).getMessage());
        assertThrows(IOException.class, () -> client.sendCollection(ByteString.EMPTY));
        assertThrows(IOException.class, () -> client.sendCollection(ByteString.copyFrom(new byte[16385])));
    }

    @Test public void localFullSdkSinglePostAndInvalidFrames() throws Exception {
        var client = new SharkTransport("127.0.0.1", receiver, () -> token);
        var readers = new EnumMap<Slot, FullCollectorSdk.Reader>(Slot.class);
        samples(guard().build()).forEach((slot, raw) ->
            readers.put(slot, () -> new FullCollectorSdk.Snapshot(raw)));
        try (var sdk = new FullCollectorSdk(CONFIG, readers)) {
            var sample = sdk.collectLocal();
            assertEquals(FullCollectorSdk.Status.OK, sample.getStatus());
            assertEquals(readers.size(), sample.getPayloads());
            client.sendCollection(sample.getEnvelope());
            var body = CollectionEnvelope.parseFrom(sample.getEnvelope());
            var block = body.getBlocks(0);
            for (var bad : List.of(body.toBuilder().setMajor(2), body.toBuilder().setScanId(request(1).getRequestId()),
                    body.toBuilder().setPlan(AndroidFullV1.plan(99)), body.toBuilder().removeBlocks(0),
                    body.toBuilder().addBlocks(block), body.toBuilder().setBlocks(0, block.toBuilder()
                        .setPayload(ByteString.copyFrom(new byte[]{1}))))) {
                assertEquals("Unexpected receipt: HTTP 400", assertThrows(IOException.class,
                    () -> client.sendCollection(bad.build().toByteString())).getMessage());
            }
        }
    }

    @Test public void fullSdkAndMissingReader() throws Exception {
        var client = new SharkTransport("127.0.0.1", port, () -> token);
        assertThrows(Contract.Rejection.class, () -> client.open(request(AndroidFullV1.SCENARIO),
            AndroidFullV1.plan(CONFIG + 1), AndroidFullV1.ITEMS));
        for (boolean gap : new boolean[]{false, true}) {
            var session = client.open(request(AndroidFullV1.SCENARIO), AndroidFullV1.plan(CONFIG), AndroidFullV1.ITEMS);
            var readers = new EnumMap<Slot, FullCollectorSdk.Reader>(Slot.class);
            samples(guard().build()).forEach((slot, raw) -> {
                if (!gap || slot != Slot.GUARD) readers.put(slot, () -> new FullCollectorSdk.Snapshot(raw));
            });
            try (var sdk = new FullCollectorSdk(CONFIG, readers)) {
                var collected = sdk.collect(session.requestId(), session.grant(), session.authorizationFrame(),
                    session.nowMs());
                assertEquals(FullCollectorSdk.Status.OK, collected.getStatus());
                var frame = collected.getRequest();
                var bad = EvaluationRequest.parseFrom(frame).toBuilder().clearChallenge().build().toByteString();
                assertThrows(Contract.Rejection.class, () -> session.submit(bad));
                var result = session.submit(frame);
                assertEquals(gap ? EvaluationStatus.EVALUATION_PARTIAL : EvaluationStatus.EVALUATED, result.getStatus());
                assertEquals(!gap, result.getRisk().hasRating());
                assertEquals(result, session.submit(frame));
            }
        }
    }
}
