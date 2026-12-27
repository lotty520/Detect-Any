package com.detectany.protocol;

import com.detectany.protocol.v1.*;
import static com.detectany.protocol.Contract.*;
import static com.detectany.protocol.Contract.Error.MALFORMED;

/** Cross-field checks after wire presence, type, length and enum checks. */
final class Semantics {
    private Semantics() {}

    static void block(ObservationBlock b) {
        ItemCoverage c = b.getCoverage();
        boolean usable = b.getStatus() == ExecutionStatus.OK || b.getStatus() == ExecutionStatus.PARTIAL;
        require(usable == b.hasPayload() && (!usable || !b.getPayload().isEmpty()), MALFORMED);
        require(c.hasAttempted() || !c.hasResolved(), MALFORMED);
        require(c.getResolved() <= c.getAttempted() && c.getAttempted() <= c.getPlanned(), MALFORMED);
        switch (c.getProgress()) {
            case FINISHED:
                require(c.hasResolved() && c.getAttempted() == c.getPlanned(), MALFORMED);
                break;
            case NOT_STARTED:
                require(c.hasResolved() && c.getAttempted() == 0, MALFORMED);
                break;
            case UNKNOWN:
                require(!c.hasAttempted(), MALFORMED);
                break;
            case IN_PROGRESS_AT_STOP: break;
            default: throw new Rejection(MALFORMED);
        }
        boolean complete = c.getProgress() == Progress.FINISHED;
        Reason reason = b.getReason();
        switch (b.getStatus()) {
            case OK: require(complete && c.getResolved() == c.getPlanned() && reason == Reason.NONE, MALFORMED); break;
            case PARTIAL:
                require(complete && c.getResolved() < c.getPlanned() &&
                    (reason == Reason.RESTRICTED || reason == Reason.DEPENDENCY_MISSING), MALFORMED);
                break;
            case FAILED:
                require((reason == Reason.READ_FAILURE || reason == Reason.NO_USABLE_READINGS)
                    && (!complete || c.getResolved() == 0), MALFORMED);
                break;
            case PERMISSION_DENIED:
                require(reason == Reason.ACCESS_DENIED && c.getResolved() == 0, MALFORMED);
                break;
            case TIMEOUT: require(!complete && reason == Reason.DEADLINE, MALFORMED); break;
            case UNSUPPORTED:
                require(c.getProgress() == Progress.NOT_STARTED &&
                    (reason == Reason.NOT_SUPPORTED || reason == Reason.PLATFORM_LIMIT), MALFORMED);
                break;
            case NOT_CONFIGURED:
                require(c.getProgress() == Progress.NOT_STARTED && reason == Reason.UNCONFIGURED, MALFORMED);
                break;
            default: throw new Rejection(MALFORMED);
        }
        if (c.hasPaths()) {
            PathCounts p = c.getPaths();
            require(c.hasResolved() && (long) p.getPresent() + p.getAbsent() == c.getResolved()
                && (long) c.getResolved() + p.getInaccessible() == c.getAttempted()
                && p.getFailed() <= p.getInaccessible(), MALFORMED);
            if (complete && c.getResolved() == 0) {
                require(b.getStatus() == (p.getFailed() == 0 ? ExecutionStatus.PERMISSION_DENIED :
                    ExecutionStatus.FAILED), MALFORMED);
            }
        }
    }

    static void session(SessionResponse s) {
        version(s.getMajor(), s.getMinor());
        boolean granted = s.getStatus() == SessionStatus.GRANTED;
        require(granted == s.hasGrant() && granted != s.hasError(), MALFORMED);
        if (granted) {
            SessionGrant g = s.getGrant();
            require(g.getItemsCount() > 0 && g.getExpiresAtMs() > g.getIssuedAtMs()
                && g.getDeadlineMs() <= g.getExpiresAtMs() - g.getIssuedAtMs(), MALFORMED);
        } else {
            error(s.getError(), s.getStatus() == SessionStatus.SESSION_BUSY);
        }
    }

    private static void error(ErrorDetail e, boolean transientStatus) {
        require(e.getReason() != Reason.NONE && (!e.getRetryable() || transientStatus)
            && (!e.hasRetryAfterMs() || e.getRetryable()), MALFORMED);
    }

    static void response(EvaluationResponse r) {
        version(r.getMajor(), r.getMinor());
        boolean done = r.getStatus() == EvaluationStatus.EVALUATED;
        boolean partial = r.getStatus() == EvaluationStatus.EVALUATION_PARTIAL;
        boolean assessed = done || partial;
        require(r.hasError() != done && (!done || r.hasRisk()) && (assessed || !r.hasRisk()), MALFORMED);
        require(r.hasCoverage() == assessed && r.hasVerification() == assessed && r.hasScanId() == assessed
            && r.hasPlan() == assessed && r.hasOutputVersion() == assessed, MALFORMED);
        if (r.hasError()) {
            switch (r.getStatus()) {
                case PROCESSING: case BUSY: case UNAVAILABLE: case EVALUATION_TIMEOUT:
                    error(r.getError(), true); break;
                default: error(r.getError(), false);
            }
        }
        if (!assessed) return;
        if (partial) {
            Reason reason = r.getError().getReason();
            switch (reason) {
                case PROOF_REQUIRED: case UNCALIBRATED: case NO_USABLE_READINGS:
                    require(!r.hasRisk(), MALFORMED);
                    break;
                case AUTHORIZATION: case INVALID_REQUEST: case CHALLENGE_EXPIRED:
                case RETRY_LATER: case INCOMPATIBLE:
                    throw new Rejection(MALFORMED);
                default: break;
            }
        }
        CoverageSummary c = r.getCoverage();
        CoverageState expected = c.getRequiredIncomplete() > 0 || c.getReasonsList().contains(Reason.PLAN_MISMATCH)
            ? CoverageState.INCOMPLETE : c.getRequiredLimited() > 0 ? CoverageState.LIMITED : CoverageState.COMPLETE;
        require(r.getOutputVersion() == 1 && c.getState() == expected
            && c.getRequiredOk() + c.getRequiredLimited() + c.getRequiredIncomplete() == c.getRequiredTotal()
            && c.getRequiredTotal() + c.getOptionalGaps() <= 32, MALFORMED);
        VerificationSummary verification = r.getVerification();
        boolean verified = verification.getState() == VerificationState.VERIFIED;
        require((verification.getScopesCount() > 0) ==
            (verified || verification.getState() == VerificationState.PARTLY_VERIFIED), MALFORMED);
        if (done) require(expected == CoverageState.COMPLETE && c.getOptionalGaps() == 0
            && (verified || verification.getState() == VerificationState.NOT_REQUIRED), MALFORMED);
        if (r.hasRisk()) {
            RiskSummary risk = r.getRisk();
            require(risk.hasScore() && risk.getScore() >= 0 && risk.getScore() <= 100, MALFORMED);
            require(risk.getScore() != 0 || (!risk.getConclusive() && risk.getRiskCodesCount() == 0), MALFORMED);
            require(!done || risk.hasRating(), MALFORMED);
            require(!partial || expected != CoverageState.COMPLETE || c.getOptionalGaps() > 0 ||
                !(verified || verification.getState() == VerificationState.NOT_REQUIRED), MALFORMED);
            require(new java.util.HashSet<>(risk.getRiskCodesList()).size() == risk.getRiskCodesCount(), MALFORMED);
        }
    }
}
