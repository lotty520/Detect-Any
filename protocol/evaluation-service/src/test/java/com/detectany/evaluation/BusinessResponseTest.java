package com.detectany.evaluation;

import com.detectany.engine.AcceptedFacts;
import com.detectany.engine.DecisionResult;
import com.detectany.protocol.AndroidFullV1;
import com.detectany.protocol.Limits;
import com.detectany.protocol.Wire;
import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.stream.IntStream;
import org.junit.Test;
import static org.junit.Assert.*;

public class BusinessResponseTest {
    @Test public void codesBeyondV1CapacitySuppressTheWholeRisk() {
        ByteString key = ByteString.copyFrom(new byte[16]);
        SessionGrant grant = SessionGrant.newBuilder().setScanId(key).setPlan(AndroidFullV1.plan(47))
            .addAllItems(AndroidFullV1.ITEMS).build();
        var coverage = CoverageSummary.newBuilder().setState(CoverageState.COMPLETE)
            .setRequiredTotal(grant.getItemsCount()).setRequiredOk(grant.getItemsCount())
            .setRequiredLimited(0).setRequiredIncomplete(0).setOptionalGaps(0);
        for (int count : new int[]{16, 17}) {
            var codes = IntStream.range(101, 101 + count).boxed().toList();
            var decision = new DecisionResult(80, true, AcceptedFacts.Coverage.COMPLETE, codes);
            var out = BusinessResponse.render(key, grant, EvaluationProfile.Proof.NOT_NEEDED, coverage, decision);
            assertEquals(out, Wire.response(out.toByteArray(), false, Limits.PILOT, key, grant));
            if (count == 16) {
                assertEquals(EvaluationStatus.EVALUATED, out.getStatus());
                assertEquals(codes, out.getRisk().getRiskCodesList());
            } else {
                assertEquals(EvaluationStatus.EVALUATION_PARTIAL, out.getStatus());
                assertEquals(Reason.UNCALIBRATED, out.getError().getReason());
                assertFalse(out.hasRisk());
            }
        }
    }
}
