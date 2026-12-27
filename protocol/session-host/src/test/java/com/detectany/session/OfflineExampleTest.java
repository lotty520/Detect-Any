package com.detectany.session;

import com.detectany.collector.EvaluationClient;
import com.detectany.protocol.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.*;
import java.io.*;
import java.util.Arrays;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.session.SessionTest.*;

public class OfflineExampleTest {
    /** D7 diagnostic only. Each iteration gets a fresh session, not a cached decision. */
    @Test public void measureSyntheticLoopback() throws Exception {
        int n = 30;
        long[] service = new long[n], trip = new long[n];
        try (EvaluationClient client = new EvaluationClient()) {
            for (int i = 0; i < n; i++) {
                try (MemorySession host = new MemorySession(OWNER, () -> 1, MemorySession.Proof.NOT_NEEDED)) {
                    SessionGrant grant = host.open(OWNER, REQUEST.toByteArray()).getGrant();
                    byte[] original = submit(grant);
                    BlockingQueue<EvaluationResponse> replies = new LinkedBlockingQueue<>();
                    int index = i;
                    AtomicInteger calls = new AtomicInteger();
                    long start = System.nanoTime();
                    client.start(KEY, grant, original, 5000, (raw, remaining) -> {
                        calls.incrementAndGet();
                        long begin = System.nanoTime();
                        byte[] response = host.submit(OWNER, KEY, raw).toByteArray();
                        service[index] = System.nanoTime() - begin;
                        return response;
                    }, replies::add);
                    EvaluationResponse reply = replies.poll(6, TimeUnit.SECONDS);
                    trip[i] = System.nanoTime() - start;
                    assertNotNull(reply);
                    assertTrue(reply.hasRisk());
                    assertEquals(1, calls.get());
                }
            }
        }
        report("service_ns", service);
        report("loopback_ns", trip);
    }

    private static void report(String stage, long[] times) {
        Arrays.sort(times);
        System.out.printf("%s n=%d p50=%d p95=%d p99=%d max=%d%n", stage, times.length,
            times[(times.length - 1) / 2], times[(int)Math.ceil(.95 * times.length) - 1],
            times[(int)Math.ceil(.99 * times.length) - 1], times[times.length - 1]);
    }

    @Test public void collectOnceAndEvaluateThroughInProcessTransport() throws Exception {
        for (boolean loseReply : new boolean[]{false,true}) {
            try (MemorySession host = new MemorySession(OWNER,() -> 1,MemorySession.Proof.NOT_NEEDED);
                 EvaluationClient client = new EvaluationClient()) {
                SessionResponse issued = host.open(OWNER,REQUEST.toByteArray());
                SessionGrant grant = Wire.grant(issued.toByteArray(),false,Limits.PILOT,KEY,issued.getGrant()).getGrant();
                byte[] original = submit(grant);
                EvaluationRequest message = EvaluationRequest.parseFrom(original);
                byte[] collection = message.getEnvelope().toByteArray();
                String marker = "private-fixture-value.dynamic-list";
                assertFalse(ByteString.copyFrom(collection).toStringUtf8().contains(marker));
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                bytes.write(original);
                CodedOutputStream extra = CodedOutputStream.newInstance(bytes);
                extra.writeString(1000,marker);
                extra.flush();
                AtomicInteger calls = new AtomicInteger();
                EvaluationClient.Transport loopback = (raw,remaining) -> {
                    assertArrayEquals(original,raw);
                    EvaluationResponse reply = host.submit(OWNER,KEY,raw);
                    if (calls.incrementAndGet() == 1 && loseReply) throw new IOException(marker);
                    return reply.toByteArray();
                };
                BlockingQueue<EvaluationResponse> replies = new LinkedBlockingQueue<>();
                client.start(KEY,grant,original,1000,loopback,replies::add);
                EvaluationResponse result = replies.poll(2,TimeUnit.SECONDS);
                assertNotNull(result);
                assertEquals(loseReply ? 2 : 1,calls.get());
                assertFalse(result.toByteString().toStringUtf8().contains(marker));
                assertTrue(result.hasRisk());
                EvaluationResponse changed = host.submit(OWNER,KEY,bytes.toByteArray());
                assertEquals(EvaluationStatus.CONFLICT,changed.getStatus());
                assertFalse(changed.hasRisk());
                assertFalse(changed.toByteString().toStringUtf8().contains(marker));
                assertEquals(result,host.submit(OWNER,KEY,original));
            }
        }
    }
}
