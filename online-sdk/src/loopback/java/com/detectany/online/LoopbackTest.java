package com.detectany.online;

import com.detectany.engine.OnlineDecision;
import com.detectany.engine.FullIngress;
import com.detectany.engine.FullStrategy;
import com.detectany.engine.CollectionResultV1;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.platformtrial.FullProperties;
import com.detectany.fixture.OnlineSample;
import com.detectany.fixture.OnlineProfile;
import com.detectany.fixture.OnlineFullSample;
import com.detectany.protocol.CollectionDecoder;
import com.detectany.http.SharkHttpService;
import com.detectany.session.MemorySession;
import java.net.InetSocketAddress;
import java.nio.file.*;
import java.security.KeyStore;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.*;
import okhttp3.OkHttpClient;
import org.junit.Test;
import static org.junit.Assert.*;

/** Private, ephemeral TLS identity. This test never initializes a device reader. */
public class LoopbackTest {
    @Test public void categoryRegistryMatchesTheAndroidModelAndShark() {
        var names = java.util.Arrays.stream(com.detectany.core.model.Finding.Category.values())
            .map(Enum::name).sorted().toArray();
        assertArrayEquals(names, java.util.Arrays.stream(OnlineSdk.RiskCategory.values())
            .map(Enum::name).sorted().toArray());
        assertArrayEquals(names, java.util.Arrays.stream(CollectionResultV1.RiskCategory.values())
            .map(Enum::name).sorted().toArray());
    }

    private X509TrustManager trustManager;

    private SSLContext localIdentity() throws Exception {
        Path dir = Files.createTempDirectory("shark-tls");
        Path file = dir.resolve("identity.p12");
        String password = java.util.UUID.randomUUID().toString();
        try {
            ProcessBuilder keytool = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "loopback", "-storetype", "PKCS12", "-keystore", file.toString(),
                "-storepass:env", "TEST_PASSWORD", "-keyalg", "EC", "-dname", "CN=loopback",
                "-ext", "SAN=ip:127.0.0.1", "-validity", "1");
            keytool.environment().put("TEST_PASSWORD", password);
            assertEquals(0, keytool.start().waitFor());
            var store = KeyStore.getInstance(file.toFile(), password.toCharArray());
            var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keys.init(store, password.toCharArray());
            var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trust.init(store);
            var context = SSLContext.getInstance("TLS");
            context.init(keys.getKeyManagers(), trust.getTrustManagers(), null);
            trustManager = (X509TrustManager) trust.getTrustManagers()[0];
            return context;
        } finally {
            Files.deleteIfExists(file);
            Files.delete(dir);
        }
    }

    @Test public void fullScopeRequiresFullPolicyAndKeepsGaps() throws Exception {
        var context = localIdentity();
        var owner = new MemorySession.Principal("synthetic","full");
        var token = java.util.UUID.randomUUID().toString();
        var callbacks = new AtomicInteger();
        try (var host = SharkHttpService.listenOnlineFull(new InetSocketAddress("127.0.0.1",0),
                context, owner, (who,raw) -> who.equals(owner) && token.equals(raw),
                OnlineProfile.create(), OnlineDecision.Policy.FULL, result -> {
                    assertEquals("L2",result.tier);
                    assertEquals("android-l2-v26-r4",result.policyVersion);
                    assertEquals(12,result.coverage.planned);
                    assertEquals(10,result.coverage.unconfigured);
                    assertEquals("UNCONFIGURED", result.items.get(1).reason);
                    assertEquals("INCOMPLETE",result.decision.coverage);
                    assertEquals(0,result.risk.score);
                    assertFalse(result.toJson().contains("services"));
                    assertFalse(result.toJson().contains("groups"));
                    callbacks.incrementAndGet();
                })) {
            var origin = new OnlineTransport("127.0.0.1", host.port(),
                new OkHttpClient.Builder().sslSocketFactory(context.getSocketFactory(),trustManager));
            byte[] frame = OnlineFullSample.frame(true,false).toByteArray();
            var checked = CollectionDecoder.onlineFull(frame);
            assertFalse(checked.samples.containsKey(5));
            var call = origin.new Submission(token, checked.envelope.toByteArray());
            assertEquals(OnlineTransport.Delivery.ACCEPTED,call.execute(TimeUnit.SECONDS.toNanos(5)));
            assertEquals(200,call.httpStatus());
            assertFalse(call.summary().contains("riskCodes"));
            var wrong = origin.new Submission(token,OnlineSample.frame(false).toByteArray());
            assertEquals(OnlineTransport.Delivery.REJECTED,wrong.execute(TimeUnit.SECONDS.toNanos(5)));
            assertEquals(1,callbacks.get());
        }
    }

    @Test public void c5CannotAffectDecisionOrReachBusinessCallback() throws Exception {
        var context = localIdentity();
        var owner = new MemorySession.Principal("synthetic","full");
        var token = java.util.UUID.randomUUID().toString();
        var results = new LinkedBlockingQueue<CollectionResultV1>();
        var local = FullProjectionTest.local();
        var withApps = FullProjectionTest.project(local,null,null);
        var apps = local.remove(Slot.APPS);
        var withoutApps = FullProjectionTest.project(local,null,null);
        assertArrayEquals(withApps,withoutApps);
        try (var host = SharkHttpService.listenOnlineFull(new InetSocketAddress("127.0.0.1",0),
                context,owner,(who,raw) -> who.equals(owner) && token.equals(raw),
                OnlineProfile.create(),OnlineDecision.Policy.FULL,results::add)) {
            var origin = new OnlineTransport("127.0.0.1",host.port(),
                new OkHttpClient.Builder().sslSocketFactory(context.getSocketFactory(),trustManager));
            String output = null, summary = null;
            for (byte[] bytes : new byte[][]{withApps,withoutApps}) {
                var call = origin.new Submission(token,bytes);
                assertEquals(OnlineTransport.Delivery.ACCEPTED,call.execute(TimeUnit.SECONDS.toNanos(5)));
                assertEquals(1,results.size());
                var result = results.remove();
                assertEquals(12,result.coverage.planned);
                assertEquals(12,result.items.size());
                assertEquals(result.clientSummaryJson(2),call.summary());
                if (output != null) {
                    assertEquals(output,result.toJson());
                    assertEquals(summary,call.summary());
                }
                output = result.toJson();
                summary = call.summary();
            }
            var envelope = CollectionDecoder.onlineFull(withApps).envelope;
            var item = Slot.APPS.item;
            var extra = envelope.getBlocks(0).toBuilder().setItemId(item.getItemId())
                .setCollectorId(item.getCollectorId()).setCapabilityId(item.getCapabilityId())
                .setSchemaId(item.getSchemaId()).setSchemaVersion(item.getSchemaVersion())
                .setImplementationVersion(item.getImplementationVersion())
                .setPayload(FullProjectionTest.body(Slot.APPS,apps).build().toByteString());
            var forged = envelope.toBuilder().addBlocks(4,extra).build().toByteArray();
            var bad = origin.new Submission(token,forged);
            assertEquals(OnlineTransport.Delivery.REJECTED,bad.execute(TimeUnit.SECONDS.toNanos(5)));
            assertEquals(400,bad.httpStatus());
            assertNull(bad.summary());
            assertTrue(results.isEmpty());
        }
    }

    private static FullRead syntheticFullReader(byte[] bytes, AtomicInteger reads) {
        var sources = new java.util.EnumMap<Slot,FullRead.Source>(Slot.class);
        var decoded = CollectionDecoder.onlineFull(bytes);
        for (Slot slot : com.detectany.protocol.AndroidOnlineV2.SLOTS) {
            var value = decoded.samples.get(slot.item.getItemId()).toByteString();
            sources.put(slot,scan -> {
                reads.incrementAndGet();
                return BoundSample.newBuilder().setItemId(slot.item.getItemId())
                    .setScanId(scan).setSample(value).build();
            });
        }
        return new FullRead(sources);
    }

    @Test public void configuredTablesStayLocal() throws Exception {
        var context = localIdentity();
        var owner = new MemorySession.Principal("synthetic","full");
        var token = java.util.UUID.randomUUID().toString();
        var profile = OnlineProfile.create();
        var results = new LinkedBlockingQueue<CollectionResultV1>();
        var local = FullProjectionTest.local();
        local.put(Slot.PROPERTIES,FullProperties.parseFrom(local.get(Slot.PROPERTIES)).toBuilder()
            .setVersion(2).setAreasAvailable(false).setPredicates(0,true).build().toByteArray());
        var bytes = FullProjectionTest.project(local,null,null);
        var expected = FullStrategy.evaluate(FullIngress.online(bytes,profile).batch).decision;
        local.remove(Slot.APPS);
        local.put(Slot.POSTURE,com.detectany.protocol.platformtrial.PostureSample.parseFrom(local.get(Slot.POSTURE))
            .toBuilder().clearServices().build().toByteArray());
        assertArrayEquals(bytes,FullProjectionTest.project(local,null,null));
        for (var block : CollectionDecoder.onlineFull(bytes).envelope.getBlocksList()) {
            assertNotEquals(5,block.getItemId());
            var sample = BoundSample.parseFrom(block.getPayload());
            assertEquals(0,sample.getGroupsCount()+sample.getDomainsCount());
        }
        try (var host = SharkHttpService.listenOnlineFull(new InetSocketAddress("127.0.0.1",0),
                context,owner,(who,raw) -> who.equals(owner) && token.equals(raw),
                profile,OnlineDecision.Policy.FULL,results::add)) {
            var origin = new OnlineTransport("127.0.0.1",host.port(),
                new OkHttpClient.Builder().sslSocketFactory(context.getSocketFactory(),trustManager));
            var reads = new AtomicInteger();
            var unused = new OnlineSdk.Reader() {
                public byte[] collect(long start, long budget) { throw new AssertionError("L1 must not run"); }
                public void close() {}
            };
            var receipts = new LinkedBlockingQueue<OnlineSdk.Receipt>();
            try (var sdk = new OnlineSdk(origin,"full",(p,t) -> t == OnlineSdk.Tier.L2,(p,t) -> token,
                    Runnable::run,unused,syntheticFullReader(bytes, reads))) {
                sdk.collectAndSubmit(OnlineSdk.Tier.L2,receipts::add);
                var receipt = receipts.poll(8,TimeUnit.SECONDS);
                assertNotNull(receipt);
                assertEquals(OnlineSdk.Delivery.ACCEPTED,receipt.delivery);
                assertEquals(results.element().scanId, receipt.result.scanId);
                assertEquals(results.element().risk.score, receipt.result.risk.score);
                assertEquals(results.element().risk.categories.toString(), receipt.result.risk.categories.toString());
                assertEquals(results.element().decision.coverage, receipt.result.policyCoverage.name());
                assertSame(receipt.coverage, receipt.result.coverage);
                assertEquals(12,receipt.coverage.planned);
                assertEquals(12,receipt.coverage.attempted);
                assertEquals(12,reads.get());
                assertEquals(results.element().coverage.complete,receipt.coverage.complete);
                assertEquals(results.element().coverage.partial,receipt.coverage.partial);
                assertEquals(results.element().coverage.unavailable,receipt.coverage.unavailable);
                assertTrue(receipts.isEmpty());
            }
            var result = results.remove();
            assertEquals(expected.score.intValue(),result.risk.score);
            assertEquals(expected.conclusive,result.risk.conclusive);
            assertEquals(expected.riskCodes,result.risk.riskCodes);
            assertEquals(expected.coverage.name(),result.decision.coverage);
            assertEquals(12,result.items.size());
            assertEquals(0,result.coverage.unconfigured);
            assertEquals("DEPENDENCY_MISSING",result.items.get(2).reason);
            assertEquals(12,result.items.get(2).observations.get(0).value);
            assertTrue(result.coverage.partial > 0);
            assertFalse(result.toJson().contains("services"));
            assertFalse(result.toJson().contains("groups"));
            assertTrue(results.isEmpty());
        }
    }

    // ON-FR-003/006. Hold the second response after consumption so shutdown cannot
    // be mistaken for an unsent request or a return of the first successful result.
    @Test public void stopInFlightAndRestoreOnlyWithMatchingPolicy() throws Exception {
        var context = localIdentity();
        for (var tier : OnlineSdk.Tier.values()) {
            boolean quick = tier == OnlineSdk.Tier.L1;
            var policy = quick ? OnlineDecision.Policy.QUICK : OnlineDecision.Policy.FULL;
            var other = quick ? OnlineDecision.Policy.FULL : OnlineDecision.Policy.QUICK;
            var token = java.util.UUID.randomUUID().toString();
            var owner = new MemorySession.Principal("synthetic", tier.name());
            var requests = new AtomicInteger();
            var callbacks = new AtomicInteger();
            var reads = new AtomicInteger();
            var credentials = new AtomicInteger();
            var entered = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var finished = new CountDownLatch(1);
            var queue = new LinkedBlockingQueue<OnlineSdk.Receipt>();
            class Scope {
                boolean verify(MemorySession.Principal subject, String raw) {
                    requests.incrementAndGet();
                    return owner.equals(subject) && token.equals(raw);
                }
                void consume(CollectionResultV1 result) {
                    if (callbacks.incrementAndGet() != 2) return;
                    entered.countDown();
                    try {
                        if (release.await(5, TimeUnit.SECONDS)) finished.countDown();
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
                SharkHttpService open(int port, OnlineDecision.Policy selected) throws Exception {
                    var address = new InetSocketAddress("127.0.0.1", port);
                    return quick
                        ? SharkHttpService.listenOnline(address, context, owner, this::verify, selected, this::consume)
                        : SharkHttpService.listenOnlineFull(address, context, owner, this::verify,
                            OnlineProfile.create(), selected, this::consume);
                }
            }
            var scope = new Scope();
            var reader = new OnlineSdk.Reader() {
                public byte[] collect(long start, long budget) {
                    return OnlineSample.frame(reads.incrementAndGet() == 1).toByteArray();
                }
                public void close() {}
            };
            int port;
            try (var host = scope.open(0, policy)) {
                port = host.port();
                var transport = new OnlineTransport("127.0.0.1", port,
                    new OkHttpClient.Builder().sslSocketFactory(context.getSocketFactory(),trustManager));
                var full = quick ? null : syntheticFullReader(
                    FullProjectionTest.project(FullProjectionTest.local(),null,null), reads);
                try (var sdk = new OnlineSdk(transport,"integrity",(p,t) -> t == tier,
                        (p,t) -> { credentials.incrementAndGet(); return token; }, Runnable::run,reader,full)) {
                    sdk.collectAndSubmit(tier,queue::add);
                    var first = queue.poll(8,TimeUnit.SECONDS);
                    assertNotNull(first);
                    assertEquals(OnlineSdk.Delivery.ACCEPTED, first.delivery);
                    assertNotNull(first.result);
                    var handle = sdk.collectAndSubmit(tier,queue::add);
                    assertTrue(entered.await(5,TimeUnit.SECONDS));
                    sdk.close();
                    handle.cancel();
                    var stopped = queue.poll(2,TimeUnit.SECONDS);
                    assertNotNull(stopped);
                    assertEquals(OnlineSdk.Reason.CLOSED, stopped.reason);
                    assertEquals(OnlineSdk.Delivery.UNKNOWN, stopped.delivery);
                    assertNull(stopped.result);
                    release.countDown();
                    assertTrue(finished.await(2,TimeUnit.SECONDS));
                    sdk.collectAndSubmit(tier,queue::add);
                    var refused = queue.poll(2,TimeUnit.SECONDS);
                    assertNotNull(refused);
                    assertEquals(OnlineSdk.Reason.CLOSED, refused.reason);
                    assertEquals(OnlineSdk.Delivery.NOT_SENT, refused.delivery);
                    assertNull(refused.result);
                } finally {
                    release.countDown();
                }
            }
            if (quick) assertThrows(NullPointerException.class, () -> scope.open(port, null).close());
            else assertThrows(IllegalArgumentException.class, () -> scope.open(port, null).close());
            assertThrows(IllegalArgumentException.class, () -> scope.open(port, other).close());
            try (var restored = scope.open(port, policy)) {
                assertEquals(port, restored.port());
                assertNull(queue.poll(200,TimeUnit.MILLISECONDS));
                assertEquals(quick ? 2 : 24, reads.get());
                assertEquals(2,credentials.get());
                assertEquals(2,requests.get());
                assertEquals(2,callbacks.get());
            }
        }
    }

    @Test public void minimalHost() throws Exception {
        var context = localIdentity();
        var owner = new MemorySession.Principal("synthetic","integrity");
        var callbacks = new AtomicInteger();
        var requests = new AtomicInteger();
        var token = java.util.UUID.randomUUID().toString();
        var address = new InetSocketAddress("127.0.0.1", 0);
        try (var host = SharkHttpService.listenOnline(address, context, owner, (who, raw) -> {
                    requests.incrementAndGet();
                    return who.equals(owner) && token.equals(raw);
                }, OnlineDecision.Policy.QUICK, result -> {
                    assertEquals("android-l1-v26-r4", result.policyVersion);
                    assertEquals("DECIDED",result.decision.status);
                    assertTrue(result.risk.score > 0);
                    assertEquals(java.util.List.of(203),result.risk.riskCodes);
                    if (callbacks.incrementAndGet() == 2) throw new IllegalStateException("consumer failed");
                })) {
            var queue = new LinkedBlockingQueue<OnlineSdk.Receipt>();
            var builder = new OkHttpClient.Builder().sslSocketFactory(context.getSocketFactory(),trustManager);
            var synthetic = new OnlineSdk.Reader() {
                public byte[] collect(long start, long budget) { return OnlineSample.frame(true).toByteArray(); }
                public void close() {}
            };
            try (var sdk = new OnlineSdk(new OnlineTransport("127.0.0.1",host.port(),builder),
                    "integrity",(p,t) -> true,(p,t) -> token,Runnable::run,synthetic)) {
                for (var delivery : new OnlineSdk.Delivery[]{OnlineSdk.Delivery.ACCEPTED,OnlineSdk.Delivery.UNKNOWN}) {
                    sdk.collectAndSubmit(OnlineSdk.Tier.L1,queue::add);
                    var reply = queue.poll(6,TimeUnit.SECONDS);
                    assertEquals(delivery,reply.delivery);
                    if (delivery == OnlineSdk.Delivery.ACCEPTED) {
                        assertEquals(OnlineSdk.Decision.DECIDED, reply.result.decision);
                        assertTrue(reply.result.risk.score > 0);
                        assertEquals(java.util.List.of(OnlineSdk.RiskCategory.INSTRUMENTATION),
                            reply.result.risk.categories);
                        assertEquals(OnlineSdk.Tier.L1, reply.result.tier);
                    } else assertNull(reply.result);
                }
            }
            for (var transport : new OnlineTransport[]{new OnlineTransport("localhost",host.port(),builder),
                    new OnlineTransport("127.0.0.1",host.port())}) {
                try (var sdk = new OnlineSdk(transport,"integrity",(p,t) -> true,(p,t) -> token,Runnable::run,synthetic)) {
                    sdk.collectAndSubmit(OnlineSdk.Tier.L1,queue::add);
                    assertEquals(OnlineSdk.Delivery.NOT_SENT,queue.poll(6,TimeUnit.SECONDS).delivery);
                }
            }
            assertEquals(2,requests.get());
            assertEquals(2,callbacks.get());
            assertTrue(queue.isEmpty());
        }
    }
}
