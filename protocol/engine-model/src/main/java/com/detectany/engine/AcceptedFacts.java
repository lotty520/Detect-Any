package com.detectany.engine;

import java.util.*;

/** Only the admission adapter constructs this model. Collection order is plan order. */
public final class AcceptedFacts {
    public enum Coverage { COMPLETE, LIMITED, INCOMPLETE }
    public enum Status {
        OK, PARTIAL, PERMISSION_DENIED, FAILED, TIMEOUT, NOT_CONFIGURED, UNSUPPORTED,
        MISSING, INVALID, UNKNOWN_TYPE
    }

    /** Closed set of normalized scalar slots. Values use registry v1 numeric domains. */
    public enum Field {
        DIRECT, LIBC, JAVA, KIND, EXECUTABLE, NATIVE_DELTA, JAVA_DELTA, CONFIRMATION,
        SOURCE, STATE, MATCH, PREDICATE_RESULT, RELATION, BOOT_STATE, SAMPLE_PHASE,
        PREDICATE_ID, COMPLETENESS, FALLBACK_REASON
    }

    public static final class Fact {
        public final int observation, target;
        public final Map<Field, Integer> values;
        /** References encode item in the upper 32 bits, observation in the lower 32. Scan is implicit. */
        public final List<Long> references;

        Fact(int observation, int target, EnumMap<Field, Integer> values, List<Long> references) {
            this.observation = observation;
            this.target = target;
            this.values = Collections.unmodifiableMap(new EnumMap<>(values));
            this.references = immutable(references);
        }
    }

    public static final class Counts {
        public final int planned;
        public final Integer attempted, resolved, present, absent, inaccessible, failed;
        Counts(int planned, Integer attempted, Integer resolved, Integer present, Integer absent,
               Integer inaccessible, Integer failed) {
            this.planned = planned;
            this.attempted = attempted;
            this.resolved = resolved;
            this.present = present;
            this.absent = absent;
            this.inaccessible = inaccessible;
            this.failed = failed;
        }
    }

    public static final class Item {
        public final int id, capability, sourceRole;
        public final boolean required;
        public final Status status;
        public final Coverage coverage;
        public final int reason, progress;
        public final Counts counts;
        public final List<Fact> facts;

        Item(int id, int capability, int sourceRole, boolean required, Status status, Coverage coverage,
             int reason, int progress, Counts counts, List<Fact> facts) {
            this.id = id;
            this.capability = capability;
            this.sourceRole = sourceRole;
            this.required = required;
            this.status = status;
            this.coverage = coverage;
            this.reason = reason;
            this.progress = progress;
            this.counts = counts;
            this.facts = immutable(facts);
        }
    }

    private final byte[] scanId;
    public final int planVersion, configVersion, registryVersion;
    public final long evaluatedAtMs;
    public final List<Item> items;
    public final Coverage coverage;
    public final boolean unplanned, hasEvidenceInput;
    public final int optionalGaps;

    AcceptedFacts(byte[] scanId, int planVersion, int configVersion, int registryVersion,
                  long evaluatedAtMs, List<Item> items, boolean unplanned) {
        this.scanId = scanId.clone();
        this.planVersion = planVersion;
        this.configVersion = configVersion;
        this.registryVersion = registryVersion;
        this.evaluatedAtMs = evaluatedAtMs;
        this.items = immutable(items);
        this.unplanned = unplanned;
        Coverage overall = unplanned ? Coverage.INCOMPLETE : Coverage.COMPLETE;
        int gaps = 0;
        boolean usable = false;
        for (Item item : items) {
            if (item.required && item.coverage.compareTo(overall) > 0) overall = item.coverage;
            if (!item.required && item.status != Status.OK) gaps++;
            usable |= !item.facts.isEmpty();
        }
        coverage = overall;
        optionalGaps = gaps;
        hasEvidenceInput = usable;
    }

    public byte[] scanId() { return scanId.clone(); }

    static <T> List<T> immutable(List<T> items) {
        return Collections.unmodifiableList(new ArrayList<>(items));
    }
}
