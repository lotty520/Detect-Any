package com.detectany.session;

import com.detectany.evaluation.AndroidQuickEvaluation;
import com.detectany.evaluation.EvaluationProfile;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

import static com.detectany.session.SessionTest.*;
import static com.detectany.session.MemorySession.Proof.NOT_NEEDED;
import static org.junit.Assert.*;

public class ProfileTest {
    private static final EvaluationProfile BASE = AndroidQuickEvaluation.profile();
    private static final ByteString NEXT = ByteString.copyFromUtf8("0123456789abcdef");

    private static EvaluationProfile observed(Runnable action) {
        return new EvaluationProfile(BASE.scope(), BASE.plan(), BASE.items(), (key, grant, time, proof, raw) -> {
            var work = BASE.admission().prepare(key, grant, time, proof, raw);
            return () -> {
                action.run();
                return work.evaluate();
            };
        });
    }

    @Test public void lookupUsesTheEntireScopeAndRejectsDuplicatesAtomically() {
        var browser = PlatformFixtureTest.Runtime.BROWSER.context;
        var item = BASE.items().get(0).toBuilder().setCollectorId(14).setCapabilityId(40).build();
        var items = new ArrayList<>(List.of(item));
        var fixture = new EvaluationProfile(new EvaluationProfile.Scope(browser, 2), BASE.plan(), items,
            (key, grant, time, proof, raw) -> { throw new AssertionError("No real browser evaluator"); });
        items.clear();
        var request = REQUEST.toBuilder().setPlatform(browser).setScenarioId(2).build();
        try (var host = new MemorySession(OWNER, () -> 1, NOT_NEEDED, List.of(BASE, fixture))) {
            assertThrows(IllegalArgumentException.class, () -> host.publish(List.of(BASE, BASE)));
            assertThrows(IllegalArgumentException.class, () -> new EvaluationProfile(
                BASE.scope(), BASE.plan(), List.of(item, item), BASE.admission()));
            for (var other : List.of(request.toBuilder().setScenarioId(1).build(),
                    request.toBuilder().setPlatform(browser.toBuilder().setSdkBuild(2)).build(),
                    request.toBuilder().setPlatform(browser.toBuilder().setRuntimeId(1)).build(),
                    request.toBuilder().setPlatform(BASE.scope().platform()).build())) {
                assertEquals(SessionStatus.SESSION_REJECTED, host.open(OWNER, other.toByteArray()).getStatus());
            }
            assertEquals(List.of(item), host.open(OWNER, request.toByteArray()).getGrant().getItemsList());
            assertEquals(2, host.publish(List.of(BASE)));
            assertTrue(host.open(OWNER, request.toByteArray()).hasGrant());
            assertFalse(host.open(OWNER, request.toBuilder().setRequestId(NEXT).build().toByteArray()).hasGrant());
        }
    }

    @Test public void publicationPinsIssuedButUnevaluatedWork() {
        AtomicInteger previous = new AtomicInteger(), next = new AtomicInteger();
        try (var host = new MemorySession(OWNER, () -> 1, NOT_NEEDED, List.of(observed(previous::incrementAndGet)))) {
            var before = host.open(OWNER, REQUEST.toByteArray());
            host.publish(List.of(observed(next::incrementAndGet)));
            assertEquals(before, host.open(OWNER, REQUEST.toByteArray()));
            var after = host.open(OWNER, REQUEST.toBuilder().setRequestId(NEXT).build().toByteArray());
            assertTrue(host.submit(OWNER, KEY, submit(before.getGrant())).hasRisk());
            assertTrue(host.submit(OWNER, NEXT, submit(NEXT, after.getGrant())).hasRisk());
            assertEquals(1, previous.get());
            assertEquals(1, next.get());
            host.revoke(1);
            assertEquals(EvaluationStatus.EXPIRED, host.submit(OWNER, KEY, submit(before.getGrant())).getStatus());
            assertTrue(host.submit(OWNER, NEXT, submit(NEXT, after.getGrant())).hasRisk());
            assertEquals(1, next.get());
        }
    }

    @Test public void revokedWorkCannotCommitAfterAReplacement() throws Exception {
        var started = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var executor = Executors.newSingleThreadExecutor();
        var slow = observed(() -> {
            started.countDown();
            try { assertTrue(resume.await(5, TimeUnit.SECONDS)); }
            catch (InterruptedException e) { throw new AssertionError(e); }
        });
        try (var host = new MemorySession(OWNER, () -> 1, NOT_NEEDED, List.of(slow))) {
            var first = host.open(OWNER, REQUEST.toByteArray()).getGrant();
            var pending = executor.submit(() -> host.submit(OWNER, KEY, submit(first)));
            assertTrue(started.await(5, TimeUnit.SECONDS));
            host.publish(List.of(BASE));
            host.revoke(1);
            var replacement = host.open(OWNER, REQUEST.toByteArray()).getGrant();
            resume.countDown();
            var rejected = pending.get(5, TimeUnit.SECONDS);
            assertEquals(EvaluationStatus.EXPIRED, rejected.getStatus());
            assertFalse(rejected.hasRisk());
            assertTrue(host.submit(OWNER, KEY, submit(replacement)).hasRisk());
        } finally {
            resume.countDown();
            executor.shutdownNow();
        }
    }
}
