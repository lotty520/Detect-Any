package com.detectany.evaluation;

import com.detectany.engine.DecisionResult;
import com.detectany.engine.SummaryFormatter;
import com.detectany.evaluation.EvaluationProfile.Proof;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import static com.detectany.protocol.v1.EvaluationStatus.*;

/** The host exposes only the bounded v1 business projection. */
final class BusinessResponse {
    private BusinessResponse() {}

    static EvaluationResponse render(ByteString key, SessionGrant grant, Proof proof,
                                     CoverageSummary.Builder coverage, DecisionResult decision) {
        boolean missing = proof == Proof.REQUIRED_MISSING;
        SummaryFormatter.Risk risk = missing ? null :
            new SummaryFormatter().format(decision, SummaryFormatter.Access.BUSINESS_V1).risk;
        boolean overflow = risk != null && risk.codes.size() > 16;
        if (overflow) risk = null;
        VerificationSummary.Builder verified = VerificationSummary.newBuilder()
            .setState(missing ? VerificationState.UNVERIFIED : VerificationState.NOT_REQUIRED);
        if (proof == Proof.APP_ONLY) verified.setState(VerificationState.PARTLY_VERIFIED).addScopes(1);
        boolean complete = coverage.getState() == CoverageState.COMPLETE && coverage.getReasonsCount() == 0 && proof == Proof.NOT_NEEDED && risk != null;
        EvaluationResponse.Builder out = EvaluationResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(key)
            .setStatus(complete ? EVALUATED : EVALUATION_PARTIAL).setPlan(grant.getPlan())
            .setScanId(grant.getScanId()).setOutputVersion(1).setCoverage(coverage).setVerification(verified);
        if (!complete) out.setError(ErrorDetail.newBuilder().setRetryable(false).setReason(
            missing ? Reason.PROOF_REQUIRED : overflow ? Reason.UNCALIBRATED : risk == null ? Reason.NO_USABLE_READINGS : Reason.RESTRICTED));
        if (risk != null) {
            RiskSummary.Builder summary = RiskSummary.newBuilder().setScore(risk.score)
                .setConclusive(risk.conclusive).addAllRiskCodes(risk.codes);
            if (risk.rating != null) summary.setRating(Rating.valueOf(risk.rating.name()));
            out.setRisk(summary);
        }
        return out.build();
    }
}
