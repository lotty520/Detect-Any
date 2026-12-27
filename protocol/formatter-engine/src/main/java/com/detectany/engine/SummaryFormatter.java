package com.detectany.engine;

import java.util.List;

/** A public projection cannot reach the internal trace or weights. */
public final class SummaryFormatter implements RiskFormatter<SummaryFormatter.Access, SummaryFormatter.Summary> {
    public enum Access { BUSINESS_V1 }

    public static final class Risk {
        public final int score;
        public final boolean conclusive;
        public final DecisionResult.Rating rating;
        public final List<Integer> codes;
        private Risk(DecisionResult d) {
            score = d.score;
            conclusive = d.conclusive;
            rating = d.rating;
            codes = d.riskCodes;
        }
    }

    public static final class Summary {
        public final AcceptedFacts.Coverage coverage;
        public final Risk risk;
        private Summary(DecisionResult d) {
            coverage = d.coverage;
            risk = d.score == null ? null : new Risk(d);
        }
    }

    @Override public Summary format(DecisionResult decision, Access access) {
        if (access != Access.BUSINESS_V1) throw new SecurityException("View denied");
        return new Summary(decision);
    }
}
