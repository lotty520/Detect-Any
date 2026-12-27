package com.detectany.evaluation;

import com.detectany.engine.*;
import com.detectany.evaluation.EvaluationProfile.Proof;
import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;

/** Android v26 quick scope. No session storage, transport or Android dependencies. */
public final class AndroidQuickEvaluation {
    private final QuickStrategy strategy = new QuickStrategy();

    public static EvaluationProfile profile() {
        return new EvaluationProfile(new EvaluationProfile.Scope(PilotPlan.PLATFORM, 1),
            PilotPlan.VERSION, AndroidQuickV1.ITEMS, new AndroidQuickEvaluation()::prepare);
    }

    private AndroidQuickEvaluation() {}

    private EvaluationProfile.Prepared prepare(ByteString key, SessionGrant grant, long time,
                                               Proof proof, byte[] original) {
        Objects.requireNonNull(proof);
        AcceptedFacts facts = Ingress.validate(original, new PilotPlan(key, grant, time, Set.of()));
        return () -> render(key, grant, proof, facts);
    }

    private EvaluationResponse render(ByteString key, SessionGrant grant, Proof proof, AcceptedFacts facts) {
        boolean missing = proof == Proof.REQUIRED_MISSING;
        DecisionResult decision = missing ? null : strategy.evaluate(facts,QuickStrategy.Snapshot.ANDROID_V26_RULES_4);
        CoverageSummary.Builder coverage = CoverageSummary.newBuilder()
            .setState(CoverageState.valueOf(facts.coverage.name())).setOptionalGaps(facts.optionalGaps);
        int ok = 0, limited = 0, incomplete = 0;
        Set<Reason> reasons = new LinkedHashSet<>();
        if (facts.unplanned) reasons.add(Reason.PLAN_MISMATCH);
        for (AcceptedFacts.Item item : facts.items) {
            if (item.required) switch (item.coverage) {
                case COMPLETE -> ok++;
                case LIMITED -> limited++;
                case INCOMPLETE -> incomplete++;
            }
            if (item.status != AcceptedFacts.Status.OK) reasons.add(item.reason > 1 ? Reason.forNumber(item.reason)
                : item.status == AcceptedFacts.Status.MISSING ? Reason.MISSING_ITEM : Reason.INVALID_ITEM);
        }
        coverage.setRequiredTotal(ok+limited+incomplete).setRequiredOk(ok).setRequiredLimited(limited)
            .setRequiredIncomplete(incomplete).addAllReasons(reasons);
        return BusinessResponse.render(key, grant, proof, coverage, decision);
    }
}
