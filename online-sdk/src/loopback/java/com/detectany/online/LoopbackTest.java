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
            assertEquals(204,call.httpStatus());
            var wrong = origin.new Submission(token,OnlineSample.frame(false).toByteArray());
            assertEquals(OnlineTransport.Delivery.REJECTED,wrong.execute(TimeUnit.SECONDS.toNanos(5)));
            assertEquals(1,callbacks.get());
        }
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
            var sources = new java.util.EnumMap<Slot,FullRead.Source>(Slot.class);
            var decoded = CollectionDecoder.onlineFull(bytes);
            for (Slot slot : com.detectany.protocol.AndroidOnlineV2.SLOTS) {
                var value = decoded.samples.get(slot.item.getItemId()).toByteString();
                sources.put(slot,scan -> BoundSample.newBuilder().setItemId(slot.item.getItemId())
                    .setScanId(scan).setSample(value).build());
            }
            var unused = new OnlineSdk.Reader() {
                public byte[] collect(long start, long budget) { throw new AssertionError("L1 must not run"); }
                public void close() {}
            };
            var receipts = new LinkedBlockingQueue<OnlineSdk.Receipt>();
            try (var sdk = new OnlineSdk(origin,"full",(p,t) -> t == OnlineSdk.Tier.L2,(p,t) -> token,
                    Runnable::run,unused,new FullRead(sources))) {
                sdk.collectAndSubmit(OnlineSdk.Tier.L2,receipts::add);
                var receipt = receipts.poll(8,TimeUnit.SECONDS);
                assertNotNull(receipt);
                assertEquals(OnlineSdk.Delivery.ACCEPTED,receipt.delivery);
                assertEquals(12,receipt.coverage.planned);
                assertEquals(12,receipt.coverage.attempted);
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
                    assertEquals(delivery,queue.poll(6,TimeUnit.SECONDS).delivery);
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
