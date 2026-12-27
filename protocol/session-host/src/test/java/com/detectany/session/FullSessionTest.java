package com.detectany.session;

import com.detectany.collector.FullRequest;
import com.detectany.evaluation.*;
import com.detectany.protocol.*;
import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.Test;
import static com.detectany.fixture.SyntheticFullProfile.*;
import static com.detectany.fixture.SyntheticFullSamples.*;
import static com.detectany.session.SessionTest.*;
import static com.detectany.protocol.v1.EvaluationStatus.*;
import static org.junit.Assert.*;

public class FullSessionTest {
    private static final byte[] OPEN = REQUEST.toBuilder().setScenarioId(AndroidFullV1.SCENARIO).build().toByteArray();
    private final AtomicLong clock = new AtomicLong(1);

    private MemorySession host(MemorySession.Proof proof) {
        return new MemorySession(OWNER, clock::get, proof, List.of(AndroidQuickEvaluation.profile(), profile()));
    }

    private static byte[] entire(SessionGrant grant) {
        return entire(grant, guard().build());
    }

    private static byte[] entire(SessionGrant grant, GuardSample integrity) {
        FullRequest r = new FullRequest(KEY, grant, CONFIG, 1);
        samples(integrity).forEach(r::add);
        return r.finish(1);
    }

    private static List<ObservationBlock> blocks(byte[] bytes) throws Exception {
        return new ArrayList<>(CollectionEnvelope.parseFrom(EvaluationRequest.parseFrom(bytes).getEnvelope()).getBlocksList());
    }

    private static byte[] rewrite(byte[] frame, List<ObservationBlock> blocks) throws Exception {
        var request = EvaluationRequest.parseFrom(frame);
        var body = CollectionEnvelope.parseFrom(request.getEnvelope()).toBuilder()
            .clearBlocks().addAllBlocks(blocks).build();
        return request.toBuilder().setEnvelope(body.toByteString()).build().toByteArray();
    }

    @Test public void completeRoundReorderedAndRetried() throws Exception {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            SessionGrant grant = host.open(OWNER, OPEN).getGrant();
            byte[] frame = entire(grant);
            var shuffled = blocks(frame);
            Collections.reverse(shuffled);
            byte[] data = rewrite(frame, shuffled);
            var result = host.submit(OWNER, KEY, data);
            assertEquals(EVALUATED, result.getStatus());
            assertEquals(grant.getItemsCount(), result.getCoverage().getRequiredOk());
            assertEquals(0, result.getRisk().getScore());
            assertEquals(Rating.LOW, result.getRisk().getRating());
            assertEquals(result, host.submit(OWNER, KEY, data));
            assertEquals(CONFLICT, host.submit(OWNER, KEY, frame).getStatus());
            assertEquals(result, Wire.response(result.toByteArray(), false, Limits.PILOT, KEY, grant));
            host.revoke(1);
            assertEquals(EXPIRED, host.submit(OWNER, KEY, data).getStatus());
        }
    }

    @Test public void allSourcesWithMissingIntegrityAreStillLimited() throws Exception {
        for (var missing : List.of(Baseline.BASELINE_NOT_CONFIGURED, Baseline.BASELINE_UNAVAILABLE)) {
            try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
                var grant = host.open(OWNER, OPEN).getGrant();
                var frame = entire(grant, guard().setSignature(missing).setDex(missing).build());
                var result = host.submit(OWNER, KEY, frame);
                assertEquals(EVALUATION_PARTIAL, result.getStatus());
                assertEquals(grant.getItemsCount() - 1, result.getCoverage().getRequiredOk());
                assertEquals(1, result.getCoverage().getRequiredLimited());
                assertEquals(0, result.getCoverage().getRequiredIncomplete());
                assertEquals(List.of(Reason.RESTRICTED), result.getCoverage().getReasonsList());
                assertTrue(result.hasRisk());
                assertEquals(0, result.getRisk().getScore());
                assertFalse(result.getRisk().hasRating());
                assertEquals(result, host.submit(OWNER, KEY, frame));
            }
        }
    }

    @Test public void badChallengeAndOversizeDoNotClaimGrant() throws Exception {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            var grant = host.open(OWNER, OPEN).getGrant();
            byte[] frame = entire(grant);
            var wrong = EvaluationRequest.parseFrom(frame).toBuilder().setChallenge(ByteString.copyFrom(new byte[32]));
            assertEquals(INVALID, host.submit(OWNER, KEY, wrong.build().toByteArray()).getStatus());
            assertEquals(INVALID, host.submit(OWNER, KEY, new byte[Limits.PILOT.frame + 1]).getStatus());
            assertEquals(EVALUATED, host.submit(OWNER, KEY, frame).getStatus());
            clock.set(grant.getExpiresAtMs());
            assertEquals(EXPIRED, host.submit(OWNER, KEY, frame).getStatus());
        }
    }

    @Test public void staleAndDuplicateBlocksCannotCarryAPositiveIntoTheNewScan() throws Exception {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            var grant = host.open(OWNER, OPEN).getGrant();
            var data = entire(grant);
            var list = blocks(data);
            var duplicate = list.get(0);
            list.add(duplicate);
            var other = host.open(OWNER, REQUEST.toBuilder().setScenarioId(AndroidFullV1.SCENARIO)
                .setRequestId(ByteString.copyFromUtf8("another-request!")).build().toByteArray()).getGrant();
            var stale = new FullRequest(KEY, other, CONFIG, 1);
            stale.add(Slot.GUARD, guard().setSignature(Baseline.BASELINE_DIFFERENT).build().toByteArray());
            list.set(grant.getItemsCount() - 1, blocks(stale.finish(1)).get(0));
            list.add(duplicate.toBuilder().setItemId(999).build());
            var result = host.submit(OWNER, KEY, rewrite(data, list));
            assertEquals(EVALUATION_PARTIAL, result.getStatus());
            assertEquals(2, result.getCoverage().getRequiredIncomplete());
            assertTrue(result.getCoverage().getReasonsList().containsAll(List.of(Reason.PLAN_MISMATCH, Reason.INVALID_ITEM)));
            assertTrue(result.hasRisk());
            assertFalse(result.getRisk().hasRating());
            assertEquals(0, result.getRisk().getScore());
            assertEquals(0, result.getRisk().getRiskCodesCount());
        }
    }

    @Test public void preserveIndependentStrongEvidenceAndExplicitDeadline() throws Exception {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            var grant = host.open(OWNER, OPEN).getGrant();
            var r = new FullRequest(KEY, grant, CONFIG, 1);
            r.add(Slot.GUARD, guard().setSignature(Baseline.BASELINE_DIFFERENT).build().toByteArray());
            byte[] frame = r.finish(1);
            var list = blocks(frame);
            list.add(blocks(entire(grant)).get(0).toBuilder().clearPayload().setStatus(ExecutionStatus.TIMEOUT)
                .setReason(Reason.DEADLINE).setCoverage(ItemCoverage.newBuilder().setPlanned(1)
                    .setProgress(Progress.UNKNOWN)).build());
            var result = host.submit(OWNER, KEY, rewrite(frame, list));
            assertEquals(EVALUATION_PARTIAL, result.getStatus());
            assertTrue(result.getCoverage().getReasonsList().containsAll(List.of(Reason.MISSING_ITEM, Reason.DEADLINE)));
            assertTrue(result.getRisk().getConclusive());
            assertEquals(List.of(205), result.getRisk().getRiskCodesList());
        }
    }

    @Test public void requireProofOrUsableInputBeforeShowingRisk() {
        for (var proof : MemorySession.Proof.values()) {
            try (var host = host(proof)) {
                var grant = host.open(OWNER, OPEN).getGrant();
                byte[] data = proof == MemorySession.Proof.NOT_NEEDED ?
                    new FullRequest(KEY, grant, CONFIG, 1).finish(1) : entire(grant);
                var response = host.submit(OWNER, KEY, data);
                assertEquals(EVALUATION_PARTIAL, response.getStatus());
                assertEquals(proof == MemorySession.Proof.APP_ONLY, response.hasRisk());
                if (proof == MemorySession.Proof.REQUIRED_MISSING) assertEquals(Reason.PROOF_REQUIRED, response.getError().getReason());
                if (proof == MemorySession.Proof.NOT_NEEDED) assertEquals(Reason.NO_USABLE_READINGS, response.getError().getReason());
            }
        }
    }

    @Test public void senderRejectsWrongConfigExpiredGrantDuplicatesAndIllegalGroups() {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            var grant = host.open(OWNER, OPEN).getGrant();
            assertThrows(Contract.Rejection.class, () -> new FullRequest(KEY, grant, CONFIG + 1, 1));
            var wrapped = grant.toBuilder().setExpiresAtMs(Long.MIN_VALUE).build();
            assertThrows(Contract.Rejection.class, () -> new FullRequest(KEY, wrapped, CONFIG, 1));
            var wrongSlot = grant.toBuilder().setItems(0, grant.getItems(1)).build();
            assertThrows(Contract.Rejection.class, () -> new FullRequest(KEY, wrongSlot, CONFIG, 1));
            assertThrows(Contract.Rejection.class, () -> new FullRequest(KEY, grant, CONFIG, 1).finish(10001));
            var r = new FullRequest(KEY, grant, CONFIG, 1);
            r.add(Slot.GUARD, guard().build().toByteArray());
            assertThrows(Contract.Rejection.class, () -> r.add(Slot.GUARD, guard().build().toByteArray()));
            assertThrows(IllegalStateException.class, () -> r.finish(1));
            var invalid = new FullRequest(KEY, grant, CONFIG, 1);
            assertThrows(Contract.Rejection.class, () -> invalid.add(Slot.POSTURE,
                posture().addServices(0).addServices(0).build().toByteArray(), List.of(1, 1), List.of(1, 2), List.of()));
        }
    }

    @Test public void invalidGroupsAndFailedPayloadAreIsolatedOnTheServer() throws Exception {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            var grant = host.open(OWNER, OPEN).getGrant();
            var frame = entire(grant);
            var list = blocks(frame);
            var first = list.get(0);
            var bad = BoundSample.parseFrom(first.getPayload()).toBuilder().addGroups(1).build();
            list.set(0, first.toBuilder().setPayload(bad.toByteString()).build());
            list.set(1, list.get(1).toBuilder().setStatus(ExecutionStatus.FAILED).build());
            var positive = new FullRequest(KEY, grant, CONFIG, 1);
            positive.add(Slot.GUARD, guard().setSignature(Baseline.BASELINE_DIFFERENT).build().toByteArray());
            list.set(list.size() - 1, blocks(positive.finish(1)).get(0));
            var result = host.submit(OWNER, KEY, rewrite(frame, list));
            assertEquals(EVALUATION_PARTIAL, result.getStatus());
            assertEquals(2, result.getCoverage().getRequiredIncomplete());
            assertTrue(result.getCoverage().getReasonsList().contains(Reason.INVALID_ITEM));
            assertEquals(List.of(205), result.getRisk().getRiskCodesList());
        }
    }

    @Test public void aggregatePayloadBudgetIsCheckedBeforeClaim() throws Exception {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            var grant = host.open(OWNER, OPEN).getGrant();
            byte[] frame = entire(grant);
            var list = blocks(frame);
            for (int i = 0; i < 4; i++) {
                var block = list.get(i);
                var padded = BoundSample.parseFrom(block.getPayload()).toBuilder()
                    .setSample(ByteString.copyFrom(new byte[950])).build();
                list.set(i, block.toBuilder().setPayload(padded.toByteString()).build());
            }
            byte[] large = rewrite(frame, list);
            assertTrue(large.length < Limits.PILOT.envelope);
            var error = assertThrows(Contract.Rejection.class, () -> Wire.fullBlocks(large, KEY, grant));
            assertEquals(Contract.Error.LIMIT, error.reason);
            assertEquals(INVALID, host.submit(OWNER, KEY, large).getStatus());
            assertEquals(EVALUATED, host.submit(OWNER, KEY, frame).getStatus());
        }
    }

    @Test public void syntheticRoundTripTimings() {
        long[] elapsed = new long[30];
        for (int i = 0; i < elapsed.length; i++) {
            try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
                var grant = host.open(OWNER, OPEN).getGrant();
                byte[] frame = entire(grant);
                long start = System.nanoTime();
                var result = host.submit(OWNER, KEY, frame);
                elapsed[i] = System.nanoTime() - start;
                assertEquals(EVALUATED, result.getStatus());
                assertEquals(grant.getItemsCount(), result.getCoverage().getRequiredOk());
            }
        }
        Arrays.sort(elapsed);
        System.out.printf("L2 synthetic submit n=30 us p50=%d p95=%d p99=%d max=%d%n",
            elapsed[14] / 1000, elapsed[28] / 1000, elapsed[29] / 1000, elapsed[29] / 1000);
    }

    @Test public void explicitSdkGapsKeepTheOriginalPlanAndReasons() throws Exception {
        try (var host = host(MemorySession.Proof.NOT_NEEDED)) {
            var grant = host.open(OWNER, OPEN).getGrant();
            var request = new FullRequest(KEY, grant, CONFIG, 1);
            for (Slot slot : Slot.values()) {
                switch (slot) {
                    case GUARD -> request.add(slot, guard().setSignature(Baseline.BASELINE_DIFFERENT).build().toByteArray());
                    case APPS -> request.gap(slot, ExecutionStatus.PERMISSION_DENIED);
                    case MEMORY -> request.gap(slot, ExecutionStatus.FAILED);
                    default -> request.gap(slot, ExecutionStatus.NOT_CONFIGURED);
                }
            }
            var result = host.submit(OWNER, KEY, request.finish(1));
            assertEquals(EVALUATION_PARTIAL, result.getStatus());
            assertEquals(grant.getItemsCount() - 1, result.getCoverage().getRequiredIncomplete());
            assertEquals(Set.of(Reason.ACCESS_DENIED, Reason.READ_FAILURE, Reason.UNCONFIGURED),
                Set.copyOf(result.getCoverage().getReasonsList()));
            assertTrue(result.getRisk().getConclusive());
        }
    }
}
