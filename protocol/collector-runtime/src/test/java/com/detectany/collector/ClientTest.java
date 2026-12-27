package com.detectany.collector;

import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import org.junit.Test;
import static com.detectany.protocol.v1.EvaluationStatus.*;
import static org.junit.Assert.*;

public class ClientTest {
    private final ByteString key = ByteString.copyFrom(new byte[16]);
    private final SessionGrant grant = SessionGrant.newBuilder().setDeadlineMs(2000).build();

    private byte[] status(EvaluationStatus s, boolean retry, int wait) {
        ErrorDetail.Builder reason = ErrorDetail.newBuilder()
            .setReason(retry ? Reason.RETRY_LATER : Reason.AUTHORIZATION).setRetryable(retry);
        if (wait > 0) reason.setRetryAfterMs(wait);
        return EvaluationResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(key)
            .setStatus(s).setError(reason).build().toByteArray();
    }

    @Test public void retryOnlyOriginalWithinBudget() throws Exception {
        try (EvaluationClient client = new EvaluationClient()) {
            BlockingQueue<EvaluationResponse> replies = new LinkedBlockingQueue<>();
            AtomicInteger calls = new AtomicInteger();
            client.start(key,grant,new byte[]{7},1000,(data,remaining) -> {
                assertEquals(7,data[0]);
                data[0] = 0;
                switch (calls.incrementAndGet()) {
                    case 1: throw new IOException("fixture");
                    case 2: return status(PROCESSING,true,1);
                    default: return status(REJECTED,false,0);
                }
            },replies::add);
            assertEquals(REJECTED,replies.poll(2,TimeUnit.SECONDS).getStatus());
            assertEquals(3,calls.get());
            client.start(key,grant,new byte[]{7},100,(data,left) -> status(BUSY,true,999),replies::add);
            assertEquals(EVALUATION_TIMEOUT,replies.poll(1,TimeUnit.SECONDS).getStatus());
            client.start(key,grant,new byte[]{7},1000,(data,left) -> { throw new IOException(); },replies::add);
            assertEquals(UNAVAILABLE,replies.poll(2,TimeUnit.SECONDS).getStatus());
            assertTrue(replies.isEmpty());
        }
    }

    @Test public void lateWorkCannotFinishTwice() throws Exception {
        BlockingQueue<EvaluationResponse> replies = new LinkedBlockingQueue<>();
        CountDownLatch entered = new CountDownLatch(1), released = new CountDownLatch(1);
        try (EvaluationClient client = new EvaluationClient()) {
            EvaluationClient.Call call = client.start(key,grant,new byte[]{1},150,(data,left) -> {
                entered.countDown();
                try { Thread.sleep(2000); } catch (InterruptedException expected) { released.countDown(); }
                return status(REJECTED,false,0);
            },replies::add);
            assertTrue(entered.await(1,TimeUnit.SECONDS));
            assertEquals(EVALUATION_TIMEOUT,replies.poll(1,TimeUnit.SECONDS).getStatus());
            assertTrue(released.await(1,TimeUnit.SECONDS));
            assertFalse(call.cancel());
            EvaluationClient.Call next = client.start(key,grant,new byte[]{1},1000,(data,left) -> {
                Thread.sleep(2000); return null;
            },replies::add);
            assertTrue(next.cancel());
            assertEquals(CANCELLED,replies.take().getStatus());
            client.start(key,grant,new byte[]{1},1000,(data,left) -> {
                Thread.sleep(2000); return null;
            },replies::add);
        }
        assertEquals(CANCELLED,replies.poll(1,TimeUnit.SECONDS).getStatus());
        assertTrue(replies.isEmpty());
    }
}
