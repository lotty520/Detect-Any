package com.detectany.online;

import com.detectany.fixture.OnlineSample;
import com.detectany.protocol.v1.CollectionEnvelope;
import com.google.protobuf.ByteString;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import okhttp3.*;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.online.OnlineSdk.*;

public class OnlineSdkTest {
    final byte[] valid = OnlineSample.frame(false).toByteArray();
    final AtomicInteger reads = new AtomicInteger(), sends = new AtomicInteger();
    final BlockingQueue<Receipt> receipts = new LinkedBlockingQueue<>();
    final CountDownLatch wrote = new CountDownLatch(1), release = new CountDownLatch(1);

    OnlineSdk sdk(Authorization authorization, String credential, byte[] frame, int code) {
        var http = new OkHttpClient.Builder().addInterceptor(chain -> {
            sends.incrementAndGet();
            var body = new okio.Buffer();
            chain.request().body().writeTo(body);
            assertArrayEquals(frame,body.readByteArray());
            wrote.countDown();
            if (code == 0) {
                try { release.await(2,TimeUnit.SECONDS); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
            return new Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(code == 0 ? 204 : code).message("test").body(ResponseBody.create(new byte[0],null)).build();
        });
        return new OnlineSdk(new OnlineTransport("localhost",443,http),"integrity",authorization,
            (p,t) -> credential,Runnable::run,new Reader() {
                public byte[] collect(long start, long budget) throws InterruptedException {
                    reads.incrementAndGet();
                    if (frame == null) release.await(2,TimeUnit.SECONDS);
                    return frame;
                }
                public void close() {}
            });
    }

    Receipt next() throws Exception {
        Receipt r = receipts.poll(3,TimeUnit.SECONDS);
        assertNotNull(r);
        assertEquals(r.totalUs, r.preflightUs + r.collectUs + r.encodeUs + r.prepareUs + r.transportUs);
        return r;
    }

    @Test public void unauthorizedAndUnsupportedDoNoWork() throws Exception {
        try (OnlineSdk sdk = sdk((p,t) -> false,"ok",valid,204)) {
            sdk.collectAndSubmit(Tier.L2, receipts::add);
            assertEquals(Reason.UNSUPPORTED,next().reason);
            sdk.collectAndSubmit(Tier.L1, receipts::add);
            assertEquals(Reason.UNAUTHORIZED,next().reason);
        }
        try (OnlineSdk sdk = sdk((p,t) -> true,"bad token",valid,204)) {
            sdk.collectAndSubmit(Tier.L1, receipts::add);
            assertEquals(Reason.CREDENTIALS,next().reason);
        }
        assertEquals(0,reads.get());
        assertEquals(0,sends.get());
    }

    @Test public void revokedAndForbiddenNeverSent() throws Exception {
        AtomicInteger checks = new AtomicInteger();
        try (OnlineSdk sdk = sdk((p,t) -> checks.incrementAndGet() == 1,"ok",valid,204)) {
            sdk.collectAndSubmit(Tier.L1, receipts::add);
            assertEquals(Reason.UNAUTHORIZED,next().reason);
        }
        assertEquals(2,checks.get());
        CollectionEnvelope empty = OnlineSample.frame(false);
        for (int i=0;i<4;i++) empty = OnlineSample.gap(empty,i);
        for (byte[] invalid : new byte[][]{empty.toByteArray(), new byte[16385], ByteString.copyFrom(valid)
                .concat(ByteString.copyFrom(new byte[]{(byte)0xc0,62,1})).toByteArray()}) {
            try (OnlineSdk sdk = sdk((p,t) -> true,"ok",invalid,204)) {
                sdk.collectAndSubmit(Tier.L1, receipts::add);
                assertEquals(Reason.INVALID_FRAME,next().reason);
            }
        }
        assertEquals(0,sends.get());
    }

    @Test public void oneTerminalAndLateAckIgnored() throws Exception {
        var sdk = sdk((p,t) -> true,"ok",valid,0);
        try {
            CancelHandle handle = sdk.collectAndSubmit(Tier.L1,receipts::add);
            assertTrue(wrote.await(3,TimeUnit.SECONDS));
            sdk.collectAndSubmit(Tier.L1, receipts::add);
            assertEquals(Reason.BUSY,next().reason);
            handle.cancel();
            handle.cancel();
            var cancelled = next();
            assertEquals(Delivery.UNKNOWN,cancelled.delivery);
            assertEquals(Reason.CANCELLED,cancelled.reason);
            assertEquals(4,cancelled.coverage.complete);
        } finally {
            release.countDown();
            sdk.close();
        }
        sdk.collectAndSubmit(Tier.L1, receipts::add);
        assertEquals(Reason.CLOSED,next().reason);
        assertNull(receipts.poll(80,TimeUnit.MILLISECONDS));
        assertEquals(1,reads.get());
        assertEquals(1,sends.get());
    }

    @Test public void slowReadTimeoutAndCancel() throws Exception {
        try (var sdk = sdk((p,t) -> true,"ok",null,204)) {
            sdk.collectAndSubmit(Tier.L1,receipts::add);
            Receipt timeout = next();
            assertEquals(Reason.TIMEOUT,timeout.reason);
            assertEquals(Delivery.NOT_SENT,timeout.delivery);
            assertTrue(timeout.totalUs >= 500000);
            sdk.collectAndSubmit(Tier.L1,receipts::add).cancel();
            assertEquals(Reason.CANCELLED,next().reason);
        }
        assertEquals(0,sends.get());
    }

    @Test public void closeInFlightReleasesOnce() throws Exception {
        var sdk = sdk((p,t) -> true,"ok",valid,0);
        var handle = sdk.collectAndSubmit(Tier.L1,receipts::add);
        assertTrue(wrote.await(3,TimeUnit.SECONDS));
        sdk.close();
        handle.cancel();
        release.countDown();
        var receipt = next();
        assertEquals(Reason.CLOSED,receipt.reason);
        assertEquals(Delivery.UNKNOWN,receipt.delivery);
        assertNull(receipts.poll(80,TimeUnit.MILLISECONDS));
    }

    @Test public void recoveryRequiresAnotherExplicitCall() throws Exception {
        AtomicBoolean online = new AtomicBoolean();
        AtomicInteger requests = new AtomicInteger();
        var client = new OkHttpClient.Builder().addInterceptor(chain -> {
            requests.incrementAndGet();
            if (!online.get()) throw new java.io.IOException("offline");
            chain.request().body().writeTo(new okio.Buffer());
            return new Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(204).message("test").body(ResponseBody.create(new byte[0],null)).build();
        });
        try (var sdk = new OnlineSdk(new OnlineTransport("localhost",443,client),"integrity",
                (p,t) -> true,(p,t) -> "token",Runnable::run,new Reader() {
                    public byte[] collect(long start, long budget) { return valid; }
                    public void close() {}
                })) {
            sdk.collectAndSubmit(Tier.L1, receipts::add);
            assertEquals(Delivery.NOT_SENT,next().delivery);
            online.set(true);
            assertNull(receipts.poll(80,TimeUnit.MILLISECONDS));
            assertEquals(1,requests.get());
            sdk.collectAndSubmit(Tier.L1, receipts::add);
            assertEquals(Delivery.ACCEPTED,next().delivery);
            assertEquals(2,requests.get());
        }
    }

    @Test public void onlyEmptyAcknowledgementSucceeds() throws Exception {
        for (int code : new int[]{204,401,503,307}) {
            var partial = OnlineSample.gap(OnlineSample.frame(false),3);
            try (var sdk = sdk((p,t) -> true,"token",partial.toByteArray(),code)) {
                var handle = sdk.collectAndSubmit(Tier.L1,receipts::add);
                Receipt r = next();
                handle.cancel();
                assertEquals(code == 204 ? Delivery.ACCEPTED : code == 401 ? Delivery.REJECTED : Delivery.UNKNOWN,
                    r.delivery);
                assertEquals(3,r.coverage.complete);
                assertEquals(1,r.coverage.unconfigured);
                assertEquals(3,r.coverage.attempted);
            }
        }
        assertTrue(receipts.isEmpty());
        assertEquals(4,sends.get());
    }
}
