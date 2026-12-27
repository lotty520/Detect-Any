package com.detectany.evaluation;

import com.detectany.engine.*;
import com.detectany.protocol.AndroidFullV1;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;

/** Offline Android L2, registered explicitly with an immutable host configuration. */
public final class AndroidFullEvaluation {
    private AndroidFullEvaluation() {}

    public static EvaluationProfile profile(FullBatch.Profile configuration) {
        var scope = new EvaluationProfile.Scope(AndroidFullV1.PLATFORM, AndroidFullV1.SCENARIO);
        return new EvaluationProfile(scope, AndroidFullV1.plan(configuration.configuration), AndroidFullV1.ITEMS,
            (key, grant, now, proof, bytes) -> {
                FullBatch batch = FullIngress.validate(bytes, key, grant, now, configuration);
                return () -> render(key, grant, proof, batch);
            });
    }

    private static EvaluationResponse render(ByteString key, SessionGrant grant,
                                              EvaluationProfile.Proof proof, FullBatch batch) {
        FullStrategy.Assessment result = FullStrategy.evaluate(batch);
        Set<Reason> reasons = new LinkedHashSet<>();
        if (batch.unplanned) reasons.add(Reason.PLAN_MISMATCH);
        for (AcceptedFacts.Status status : batch.gaps.values()) {
            reasons.add(switch (status) {
                case MISSING -> Reason.MISSING_ITEM;
                case TIMEOUT -> Reason.DEADLINE;
                case FAILED -> Reason.READ_FAILURE;
                case PERMISSION_DENIED -> Reason.ACCESS_DENIED;
                case UNSUPPORTED -> Reason.NOT_SUPPORTED;
                case NOT_CONFIGURED -> Reason.UNCONFIGURED;
                default -> Reason.INVALID_ITEM;
            });
        }
        if (result.limited > 0) reasons.add(Reason.RESTRICTED);
        if (result.incomplete > batch.gaps.size()) reasons.add(Reason.READ_FAILURE);
        CoverageSummary.Builder coverage = CoverageSummary.newBuilder()
            .setState(CoverageState.valueOf(result.decision.coverage.name()))
            .setRequiredTotal(grant.getItemsCount()).setRequiredOk(result.complete)
            .setRequiredLimited(result.limited).setRequiredIncomplete(result.incomplete)
            .setOptionalGaps(0).addAllReasons(reasons);
        return BusinessResponse.render(key, grant, proof, coverage, result.decision);
    }
}
