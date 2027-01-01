package com.detectany.online;

import com.detectany.protocol.ObservationV4;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/** One explicit, authorized collection at a time. No local decision, persistent queue or retry. */
public final class OnlineSdk {
    private OnlineSdk() {}
    public enum Tier { L1, L2, L3 }
    public enum Proof { VERIFIED, BOOT_UNVERIFIED, UNAVAILABLE, UNTRUSTED, REVOKED, STATUS_UNKNOWN }
    public enum Decision { DECIDED, NO_DECISION }
    public enum PolicyCoverage { COMPLETE, LIMITED, INCOMPLETE }
    public enum Rating { LOW, MEDIUM, HIGH }
    /** Stable Shark result categories. Presence alone does not imply a conclusive finding. */
    public enum RiskCategory {
        ROOT_KERNEL, ROOT_USERSPACE, HOOK, ZYGISK,
        ATTESTATION_SPOOF, REPACKAGED, ANTI_DETECT_PRESENT, INSTRUMENTATION,
        VIRTUAL_ENV, EMULATOR, NETWORK_MITM, AUTOMATION,
        SPEED_HACK, GPS_SPOOF, CAMERA_SPOOF, DEVICE_SPOOF,
        SIM_ANOMALY, SCREEN_SHARE, REMOTE_CONTROL, OVERLAY_INJECTION
    }
    public enum Delivery { NOT_SENT, REJECTED, UNKNOWN, ACCEPTED }
    public enum Reason {
        OK, UNAUTHORIZED, CREDENTIALS, UNSUPPORTED, BUSY, CLOSED, CANCELLED, TIMEOUT,
        UNAVAILABLE, INVALID_FRAME, REJECTED, TRANSPORT, INVALID_RESULT
    }
    public static final class Coverage {
        public final int planned, configured, attempted, complete, partial, restricted, unavailable, unconfigured;

        Coverage(java.util.Map<ObservationV4.Field, ObservationV4.Reading> fields) {
            int ok = 0, some = 0, denied = 0, missing = 0, failed = 0;
            for (ObservationV4.Reading field : fields.values()) {
                switch (field.state) {
                    case COMPLETE: ok++; break;
                    case PARTIAL: some++; break;
                    case RESTRICTED: denied++; break;
                    case UNAVAILABLE: failed++; break;
                    case UNCONFIGURED: missing++; break;
                    default: throw new IllegalArgumentException("Unknown field state");
                }
            }
            planned = fields.size();
            configured = attempted = planned - missing;
            complete = ok;
            partial = some;
            restricted = denied;
            unavailable = failed;
            unconfigured = missing;
        }
    }

    public static final class Risk {
        public final int score;
        public final boolean conclusive;
        /** Null when the server could not assign a rating. */
        public final Rating rating;
        /** Unique categories ordered by name, empty when no evidence matched. */
        public final List<RiskCategory> categories;

        Risk(int score, boolean conclusive, Rating rating, List<RiskCategory> categories) {
            this.score = score;
            this.conclusive = conclusive;
            this.rating = rating;
            this.categories = Collections.unmodifiableList(new ArrayList<>(categories));
        }
    }

    /** A projection of the same decision delivered to the server-side business callback. */
    public static final class Result {
        public final int outputVersion;
        public final String scanId;
        public final Tier tier;
        public final Decision decision;
        public final PolicyCoverage policyCoverage;
        public final Coverage coverage;
        /** Absent for NO_DECISION. A real zero is preserved. */
        public final Risk risk;
        /** Present only on an L3 response. */
        public final Proof proof;

        Result(String scanId, Tier tier, Decision decision, PolicyCoverage policyCoverage,
               Coverage coverage, Risk risk, Proof proof, int version) {
            this.outputVersion = version;
            this.proof = proof;
            this.scanId = scanId;
            this.tier = tier;
            this.decision = decision;
            this.policyCoverage = policyCoverage;
            this.coverage = coverage;
            this.risk = risk;
        }
    }

    public static final class Receipt {
        public final Delivery delivery;
        public final Reason reason;
        /** Present exactly when delivery is ACCEPTED. */
        public final Result result;
        /** Absent before an admitted collection. No frame, token or per-target information. */
        public final Coverage coverage;
        public final long preflightUs, collectUs, encodeUs, prepareUs, transportUs, totalUs, callbackQueueUs;

        Receipt(Delivery delivery, Reason reason, Result result, Coverage coverage, long[] times, long queuedUs) {
            this.delivery = delivery;
            this.reason = reason;
            this.result = result;
            this.coverage = coverage;
            preflightUs = times[1];
            collectUs = times[2] - times[1];
            encodeUs = times[3] - times[2];
            prepareUs = times[4] - times[3];
            transportUs = times[5] - times[4];
            totalUs = times[5];
            callbackQueueUs = queuedUs;
        }
    }

    static long localBudgetNs(Tier tier) {
        return TimeUnit.MILLISECONDS.toNanos(tier == Tier.L3 ? 10000 : tier == Tier.L2 ? 2500 : 500);
    }

    /** Synchronous candidate submission on a worker. Closing the review cancels the one attempt. */
    public static Receipt submitCandidate(android.app.Activity owner, ScanConsent review) {
        long entered = System.nanoTime();
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper())
            throw new IllegalStateException("Use a worker thread");
        Objects.requireNonNull(owner);
        CandidateSession session = new CandidateSession(review, entered);
        return session.runForActivity(owner);
    }
}
