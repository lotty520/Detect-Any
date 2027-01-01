package com.detectany.online;

import com.detectany.online.CandidateSession.Outcome;
import com.detectany.online.OnlineSdk.*;
import com.detectany.protocol.ObservationV4.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import okhttp3.*;
import org.junit.Test;
import static org.junit.Assert.*;
import static java.util.concurrent.TimeUnit.*;

public class L2DeadlineTest {
    @Test public void elapsedEntryCannotStartOrReuseConsent() {
        ScanConsent review = ScanConsent.candidate(Tier.L2);
        assertTrue(review.approve());
        CandidateSession session = new CandidateSession(review, System.nanoTime()-MILLISECONDS.toNanos(7500));
        Receipt out = session.submit(() -> { throw new AssertionError(); });
        assertEquals(Reason.TIMEOUT,out.reason);
        assertEquals(Delivery.NOT_SENT,out.delivery);
        assertNull(out.result);
        assertNull(out.coverage);
        assertFalse(review.active("integrity",Tier.L2));
        assertEquals(Outcome.DECLINED,session.run(() -> { throw new AssertionError(); }));
    }

    @Test public void localAndTransportCannotExtendAbsoluteDeadline() {
        long start = System.nanoTime();
        SessionDeadline session = new SessionDeadline(start,Tier.L2);
        OkHttpClient http = new OkHttpClient.Builder().callTimeout(5,SECONDS).build();
        Call call = http.newCall(new Request.Builder().url("https://example.invalid").build());
        session.constrain(call);
        assertEquals(SECONDS.toNanos(5),call.timeout().timeoutNanos());
        assertEquals(start+MILLISECONDS.toNanos(7500),call.timeout().deadlineNanoTime());
        session.local(System.nanoTime());
        assertFalse(session.transport());
        assertTrue(session.expired());
        SessionDeadline expired = new SessionDeadline(start-SECONDS.toNanos(8),Tier.L2);
        expired.local(start+SECONDS.toNanos(3));
        assertTrue(expired.expired());
        assertFalse(expired.transport());
        assertEquals(Outcome.TIMEOUT,expired.await(() -> { throw new AssertionError(); }));
    }

    @Test public void localTimeoutDetachesReaderAndAllowsANewRound() throws Exception {
        blocked(Tier.L2, 2500);
    }

    @Test public void otherTiersDetachStalledReadersWithoutSending() throws Exception {
        blocked(Tier.L1, 500);
        blocked(Tier.L3, 10000);
    }

    @Test public void otherTiersIncludeEntryAndEnforceAbsoluteLimits() {
        for (Tier tier : new Tier[]{Tier.L1, Tier.L3}) {
            long budget = MILLISECONDS.toNanos(tier == Tier.L1 ? 10500 : 20000);
            long start = System.nanoTime();
            SessionDeadline window = new SessionDeadline(start,tier);
            Call call = new OkHttpClient().newCall(new Request.Builder().url("https://example.invalid").build());
            window.constrain(call);
            assertEquals(start+budget,call.timeout().deadlineNanoTime());
            ScanConsent review = ScanConsent.candidate(tier);
            assertTrue(review.approve());
            Receipt out = new CandidateSession(review,start-budget).submit(() -> { throw new AssertionError(); });
            assertEquals(Reason.TIMEOUT,out.reason);
            assertEquals(Delivery.NOT_SENT,out.delivery);
            assertNull(out.result);
        }
    }

    private void blocked(Tier tier, int ms) throws Exception {
        AtomicInteger opens = new AtomicInteger(), calls = new AtomicInteger(), closes = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1), finished = new CountDownLatch(1);
        ScanConsent review = ScanConsent.candidate(tier);
        assertTrue(review.approve());
        OkHttpClient.Builder builder = new OkHttpClient.Builder().addInterceptor(chain -> {
            assertEquals(1,calls.incrementAndGet());
            assertEquals("/v6/tickets",chain.request().url().encodedPath());
            assertTrue(chain.call().timeout().hasDeadline());
            return new Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .message("fixture").code(200).header("Content-Type","text/plain").header("Content-Length","43")
                .body(ResponseBody.create("q".repeat(43).getBytes(java.nio.charset.StandardCharsets.US_ASCII),null)).build();
        });
        CandidateSession first = new CandidateSession(review,tier,builder);
        try {
            Receipt out = first.submit(() -> {
                opens.incrementAndGet();
                Receipt busy = first.submit(() -> { throw new AssertionError(); });
                assertEquals(Reason.BUSY,busy.reason);
                assertEquals(Delivery.NOT_SENT,busy.delivery);
                return new CandidateSession.Source() {
                    public Reading read(Field field) {
                        try {
                            // Simulate a platform operation that ignores interruption.
                            for (;;) try {
                                if (release.await(ms+5000L,MILLISECONDS)) return new Reading(State.UNAVAILABLE,java.util.Collections.emptyList());
                                throw new AssertionError("Caller blocked on a stuck reader");
                            } catch (InterruptedException ignored) { }
                        } finally { finished.countDown(); }
                    }
                    public void close() { closes.incrementAndGet(); }
                };
            });
            assertEquals(1,opens.get());
            assertEquals(Reason.TIMEOUT,out.reason);
            assertEquals(Delivery.NOT_SENT,out.delivery);
            assertTrue(out.collectUs>=ms*1000L-1 && out.collectUs<(ms+2000L)*1000L);
            assertNull(out.result);
            assertNull(out.coverage);
            assertEquals(1,closes.get());
            assertEquals(Outcome.REJECTED,new SessionDeadline(System.nanoTime(),tier).await(() -> Outcome.REJECTED));
        } finally { release.countDown(); }
        assertTrue(finished.await(2,SECONDS));
        assertNull(first.result());
        assertEquals(1,calls.get());
        assertFalse(review.approve());
    }

    @Test public void completedRoundCanHandOffWhileTheOtherWorkerIsOccupied() {
        // The outer round holds one slot. Each inner round needs the same free slot.
        SessionDeadline outer = new SessionDeadline(System.nanoTime(),Tier.L3);
        assertEquals(Outcome.RECEIVED,outer.await(() -> {
            for (int i = 0; i < 2000; i++) {
                SessionDeadline next = new SessionDeadline(System.nanoTime(),Tier.L3);
                assertEquals("handoff " + i,Outcome.RECEIVED,next.await(() -> Outcome.RECEIVED));
            }
            return Outcome.RECEIVED;
        }));
    }

    @Test public void cancelledReaderStillOccupiesItsSlotUntilItExits() throws Exception {
        CountDownLatch release = new CountDownLatch(1), finished = new CountDownLatch(1);
        SessionDeadline cancelled = new SessionDeadline(System.nanoTime(),Tier.L2);
        try {
            assertEquals(Outcome.CANCELLED,cancelled.await(() -> {
                cancelled.cancel();
                try {
                    // A platform read may ignore interruption after revocation.
                    for (;;) try {
                        if (release.await(5,SECONDS)) return Outcome.CANCELLED;
                        throw new AssertionError("Reader was not released");
                    } catch (InterruptedException ignored) { }
                } finally { finished.countDown(); }
            }));
            SessionDeadline second = new SessionDeadline(System.nanoTime(),Tier.L2);
            assertEquals(Outcome.RECEIVED,second.await(() -> {
                SessionDeadline third = new SessionDeadline(System.nanoTime(),Tier.L2);
                assertEquals(Outcome.BUSY,third.await(() -> { throw new AssertionError("Over capacity"); }));
                SessionDeadline other = new SessionDeadline(System.nanoTime(),Tier.L1);
                return other.await(() -> Outcome.RECEIVED);
            }));
        } finally { release.countDown(); }
        assertTrue(finished.await(2,SECONDS));
    }

    @Test public void explicitCancellationAndInterruptionAreNotTimeouts() {
        SessionDeadline window = new SessionDeadline(System.nanoTime(),Tier.L2);
        assertEquals(Outcome.CANCELLED,window.await(() -> {
            window.cancel();
            return Outcome.RECEIVED;
        }));
        Thread.currentThread().interrupt();
        try {
            assertEquals(Outcome.CANCELLED,new SessionDeadline(System.nanoTime(),Tier.L2).await(() -> {
                new CountDownLatch(1).await(1,SECONDS);
                return Outcome.RECEIVED;
            }));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally { Thread.interrupted(); }
    }
}
