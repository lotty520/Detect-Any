package com.detectany.engine;

import java.util.*;

/** The minimal result shared by the two independent consumers. No score means no decision. */
public final class DecisionResult {
    public final Integer score;
    public final Boolean conclusive;
    public final AcceptedFacts.Coverage coverage;
    public final List<Integer> riskCodes;
    public enum Rating { LOW, MEDIUM, HIGH }
    public final Rating rating;
    public final List<Evidence> evidence;
    public final Map<String, Integer> domains, bonuses;
    private final byte[] scan;

    public byte[] scanId() { return scan.clone(); }

    public DecisionResult(Integer score, Boolean conclusive, AcceptedFacts.Coverage coverage, List<Integer> riskCodes) {
        this(score, conclusive, coverage, riskCodes, new byte[0], Collections.emptyList(),
            Collections.emptyMap(), Collections.emptyMap());
    }

    public DecisionResult(Integer score, Boolean conclusive, AcceptedFacts.Coverage coverage,
                          List<Integer> riskCodes, byte[] scan, List<Evidence> evidence,
                          Map<String, Integer> domains, Map<String, Integer> bonuses) {
        if (coverage == null || (score == null) != (conclusive == null)
            || (score == null ? !riskCodes.isEmpty() : score < 0 || score > 100)) {
            throw new IllegalArgumentException("Invalid decision");
        }
        this.score = score;
        this.conclusive = conclusive;
        this.coverage = coverage;
        this.riskCodes = AcceptedFacts.immutable(riskCodes);
        this.scan = scan.clone();
        this.evidence = AcceptedFacts.immutable(evidence);
        this.domains = Collections.unmodifiableMap(new LinkedHashMap<>(domains));
        this.bonuses = Collections.unmodifiableMap(new LinkedHashMap<>(bonuses));
        rating = score == null ? null : score >= 70 ? Rating.HIGH : score >= 40 ? Rating.MEDIUM :
            coverage == AcceptedFacts.Coverage.COMPLETE ? Rating.LOW : null;
    }
}
