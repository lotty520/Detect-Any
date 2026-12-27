package com.detectany.engine;

import com.detectany.protocol.*;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import org.junit.Test;

import static com.detectany.engine.Samples.*;
import static com.detectany.protocol.Limits.PILOT;
import static org.junit.Assert.*;

public class ExchangeTest {
    @Test public void fixedAuthorizationAndExplicitZeroRoundTrip() {
        PilotPlan auth = plan(FILES);
        SessionRequest request = SessionRequest.newBuilder().setMajor(1).setMinor(0)
            .setPlatform(PilotPlan.PLATFORM).setScenarioId(1).setRequestId(ID).build();
        assertEquals(request, Wire.request(request.toByteArray(), false, PILOT));
        SessionResponse grant = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(ID)
            .setStatus(SessionStatus.GRANTED).setGrant(auth.grant).build();
        assertEquals(grant, Wire.grant(grant.toByteArray(), false, PILOT, ID, auth.grant));
        SessionGrant unauthorized = auth.grant.toBuilder().addItems(START).build();
        assertThrows(Contract.Rejection.class, () -> Wire.grant(grant.toBuilder().setGrant(unauthorized)
            .build().toByteArray(), false, PILOT, ID, auth.grant));
        AcceptedFacts accepted = accept(auth, files(false, 0, 0));
        assertTrue(accepted.hasEvidenceInput);
        assertEquals(AcceptedFacts.Coverage.COMPLETE, accepted.coverage);

        EvaluationResponse.Builder response = EvaluationResponse.newBuilder().setMajor(1).setMinor(0)
            .setRequestId(ID).setScanId(ID).setStatus(EvaluationStatus.EVALUATED)
            .setPlan(PilotPlan.VERSION).setOutputVersion(1)
            .setCoverage(CoverageSummary.newBuilder().setState(CoverageState.COMPLETE)
                .setRequiredTotal(1).setRequiredOk(1).setRequiredLimited(0).setRequiredIncomplete(0).setOptionalGaps(0))
            .setVerification(VerificationSummary.newBuilder().setState(VerificationState.NOT_REQUIRED))
            .setRisk(RiskSummary.newBuilder().setScore(0).setConclusive(false).setRating(Rating.LOW));
        assertEquals(response.build(), Wire.response(response.build().toByteArray(), false, PILOT, ID, auth.grant));
        for (EvaluationResponse forged : new EvaluationResponse[] {
            response.clone().setOutputVersion(2).build(),
            response.clone().setRisk(response.getRisk().toBuilder().setConclusive(true)).build(),
            response.clone().setRisk(response.getRisk().toBuilder().addRiskCodes(201)).build(),
            response.clone().setStatus(EvaluationStatus.EVALUATION_TIMEOUT).build()
        }) assertThrows(Contract.Rejection.class, () ->
            Wire.response(forged.toByteArray(),false,PILOT,ID,auth.grant));
        response.setRisk(response.getRisk().toBuilder().clearScore());
        assertThrows(Contract.Rejection.class, () -> Wire.response(response.build().toByteArray(),
            false, PILOT, ID, auth.grant));
        response.clearRisk().setStatus(EvaluationStatus.EVALUATION_PARTIAL)
            .setError(ErrorDetail.newBuilder().setReason(Reason.PROOF_REQUIRED).setRetryable(false))
            .setVerification(VerificationSummary.newBuilder().setState(VerificationState.UNVERIFIED));
        assertFalse(Wire.response(response.build().toByteArray(), false, PILOT, ID, auth.grant).hasRisk());
        for (Reason reason : new Reason[]{Reason.PROOF_REQUIRED, Reason.AUTHORIZATION, Reason.UNCALIBRATED,
                Reason.NO_USABLE_READINGS, Reason.CHALLENGE_EXPIRED}) {
            EvaluationResponse smuggled = response.build().toBuilder()
                .setError(ErrorDetail.newBuilder().setReason(reason).setRetryable(false))
                .setRisk(RiskSummary.newBuilder().setScore(0).setConclusive(false)).build();
            assertThrows(Contract.Rejection.class, () -> Wire.response(smuggled.toByteArray(),
                false, PILOT, ID, auth.grant));
        }
        response.setScanId(ByteString.copyFromUtf8("other-scan-12345"));
        assertThrows(Contract.Rejection.class, () -> Wire.response(response.build().toByteArray(),
            false, PILOT, ID, auth.grant));
    }
}
