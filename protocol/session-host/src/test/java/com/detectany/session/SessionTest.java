package com.detectany.session;

import com.detectany.evaluation.AndroidQuickEvaluation;
import com.detectany.evaluation.EvaluationProfile;
import com.detectany.protocol.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import org.junit.Test;
import static com.detectany.session.MemorySession.*;
import static com.detectany.protocol.v1.EvaluationStatus.*;
import static org.junit.Assert.*;

public class SessionTest {
    static final Principal OWNER = new Principal("fixture","pilot");
    static final ByteString KEY = ByteString.copyFrom(new byte[16]);
    static final SessionRequest REQUEST = SessionRequest.newBuilder().setMajor(1).setMinor(0)
        .setRequestId(KEY).setPlatform(AndroidQuickV1.PLATFORM).setScenarioId(1).build();
    final AtomicLong now = new AtomicLong(1);

    static byte[] submit(SessionGrant grant) {
        return submit(KEY, grant);
    }

    static byte[] submit(ByteString key, SessionGrant grant) {
        PathBatch.Builder rows = PathBatch.newBuilder();
        for (int n=1;n<=4;n++) rows.addRows(PathRow.newBuilder().setObservationId(n).setTargetId(n)
            .setDirect(Reading.ABSENT).setLibc(Reading.ABSENT).setJava(Reading.ABSENT)
            .setNativeDelta(Delta.MATCH).setJavaDelta(Delta.MATCH).setExistenceConfirmation(Reading.NOT_READ));
        ObservationBlock.Builder block = ObservationBlock.newBuilder().setItemId(11).setCapabilityId(1)
            .setCollectorId(1).setSchemaId(1).setSchemaVersion(1).setImplementationVersion(1)
            .setStatus(ExecutionStatus.OK).setReason(Reason.NONE).setPayload(rows.build().toByteString())
            .setCoverage(ItemCoverage.newBuilder().setPlanned(4).setAttempted(4).setResolved(4)
                .setProgress(Progress.FINISHED).setPaths(PathCounts.newBuilder().setAbsent(4)
                    .setPresent(0).setInaccessible(0).setFailed(0)));
        CollectionEnvelope data = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0).setScanId(grant.getScanId())
            .setPlan(grant.getPlan()).setPlatform(AndroidQuickV1.PLATFORM).addBlocks(block).build();
        return EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(key)
            .setSessionId(grant.getSessionId()).setChallenge(grant.getChallenge()).setEnvelope(data.toByteString())
            .build().toByteArray();
    }

    @Test public void authorityAndProofNeverComeFromWire() throws Exception {
        for (Proof proof : Proof.values()) try (MemorySession host = new MemorySession(OWNER,now::get,proof)) {
            for (Principal other : Arrays.asList(new Principal("other","pilot"),new Principal("fixture","other"))) {
                assertFalse(host.open(other,REQUEST.toByteArray()).hasGrant());
                assertEquals(REJECTED,host.submit(other,KEY,new byte[0]).getStatus());
            }
            assertFalse(host.open(OWNER,REQUEST.toBuilder().setScenarioId(2).build().toByteArray()).hasGrant());
            SessionGrant g = host.open(OWNER,REQUEST.toByteArray()).getGrant();
            byte[] data = submit(g);
            EvaluationRequest wrong = EvaluationRequest.parseFrom(data).toBuilder().setChallenge(ByteString.copyFrom(new byte[32])).build();
            assertEquals(INVALID,host.submit(OWNER,KEY,wrong.toByteArray()).getStatus());
            EvaluationResponse r = host.submit(OWNER,KEY,data);
            assertEquals(EVALUATION_PARTIAL,r.getStatus());
            assertEquals(proof != Proof.REQUIRED_MISSING,r.hasRisk());
            if (r.hasRisk()) {
                assertTrue(r.getRisk().hasScore());
                assertEquals(0,r.getRisk().getScore());
                assertFalse(r.getRisk().hasRating());
            }
            assertEquals(proof == Proof.APP_ONLY ? Collections.singletonList(1) : Collections.emptyList(),
                r.getVerification().getScopesList());
            assertThrows(Contract.Rejection.class, () -> Wire.response(r.toByteArray(),false,Limits.PILOT,KEY,
                g.toBuilder().setScanId(ByteString.copyFrom(new byte[16])).build()));
            now.set(g.getExpiresAtMs());
            assertEquals(EXPIRED,host.submit(OWNER,KEY,data).getStatus());
            now.set(1);
            assertEquals(EXPIRED,host.submit(OWNER,KEY,data).getStatus());
            assertNotEquals(g,host.open(OWNER,REQUEST.toByteArray()).getGrant());
            assertEquals(INVALID,host.submit(OWNER,KEY,data).getStatus());
        }
    }

    @Test public void atomicIssueAndSubmission() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1), resume = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(4);
        var base = AndroidQuickEvaluation.profile();
        var gated = new EvaluationProfile(base.scope(), base.plan(), base.items(), (key, grant, time, proof, raw) -> {
            var prepared = base.admission().prepare(key, grant, time, proof, raw);
            return () -> {
                calls.incrementAndGet();
                entered.countDown();
                try { assertTrue(resume.await(5,TimeUnit.SECONDS)); }
                catch (InterruptedException ex) { throw new AssertionError(ex); }
                return prepared.evaluate();
            };
        });
        try (MemorySession host = new MemorySession(OWNER,now::get,Proof.NOT_NEEDED,List.of(gated))) {
            List<Future<SessionResponse>> requests = new ArrayList<>();
            for (int i=0;i<10;i++) requests.add(pool.submit(() -> host.open(OWNER,REQUEST.toByteArray())));
            SessionResponse issued = requests.get(0).get();
            for (Future<SessionResponse> f : requests) assertEquals(issued,f.get());
            assertEquals(SessionStatus.SESSION_CONFLICT,host.open(OWNER,
                REQUEST.toBuilder().setMinor(1).build().toByteArray()).getStatus());
            byte[] data = submit(issued.getGrant());
            Future<EvaluationResponse> owner = pool.submit(() -> host.submit(OWNER,KEY,data));
            assertTrue(entered.await(5,TimeUnit.SECONDS));
            assertEquals(PROCESSING,host.submit(OWNER,KEY,data).getStatus());
            assertEquals(CONFLICT,host.submit(OWNER,KEY,EvaluationRequest.parseFrom(data)
                .toBuilder().setMinor(1).build().toByteArray()).getStatus());
            resume.countDown();
            EvaluationResponse committed = owner.get();
            assertEquals(2,host.publish());
            assertEquals(committed,host.submit(OWNER,KEY,data));
            assertEquals(1,calls.get());
            host.revoke(1);
            assertEquals(EXPIRED,host.submit(OWNER,KEY,data).getStatus());
            assertFalse(host.submit(OWNER,KEY,data).hasRisk());
            assertTrue(host.open(OWNER,REQUEST.toByteArray()).hasGrant());
            host.revoke(2);
            assertFalse(host.open(OWNER,REQUEST.toByteArray()).hasGrant());
            host.publish();
            assertTrue(host.open(OWNER,REQUEST.toByteArray()).hasGrant());
        } finally { resume.countDown(); pool.shutdownNow(); }
    }
}
