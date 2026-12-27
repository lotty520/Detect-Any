package com.detectany.evaluation;

import com.detectany.protocol.v1.*;
import com.google.protobuf.ByteString;
import java.util.*;

/** Host-provisioned route and plan. An admission implementation must be immutable and thread-safe. */
public record EvaluationProfile(Scope scope, PlanRef plan, List<PlanItem> items, Admission admission) {
    public record Scope(PlatformContext platform, int scenario) {
        public Scope {
            Objects.requireNonNull(platform);
            if (scenario <= 0 || platform.getOsId() <= 0 || platform.getRuntimeId() <= 0
                    || platform.getSdkBuild() <= 0) throw new IllegalArgumentException("Invalid scope");
        }
    }

    public enum Proof { NOT_NEEDED, APP_ONLY, REQUIRED_MISSING }

    @FunctionalInterface
    public interface Admission {
        /** Validate before claiming the submission. Never retain the input buffer. */
        Prepared prepare(ByteString request, SessionGrant grant, long nowMs, Proof proof, byte[] original);
    }

    @FunctionalInterface
    public interface Prepared {
        /** Only the owner of the submission may evaluate it. */
        EvaluationResponse evaluate();
    }

    public EvaluationProfile {
        Objects.requireNonNull(scope);
        Objects.requireNonNull(plan);
        Objects.requireNonNull(admission);
        items = List.copyOf(items);
        if (items.isEmpty() || items.size() > 32 || plan.getPlanId() <= 0 || plan.getPlanVersion() <= 0
                || plan.getRegistryVersion() <= 0 || plan.getConfigVersion() <= 0)
            throw new IllegalArgumentException("Invalid plan");
        Set<Integer> ids = new HashSet<>();
        for (PlanItem item : items) {
            if (item.getItemId() <= 0 || !ids.add(item.getItemId()) || !item.hasRequired()
                    || item.getCapabilityId() <= 0 || item.getCollectorId() <= 0
                    || item.getImplementationVersion() <= 0 || item.getSchemaId() <= 0
                    || item.getSchemaVersion() <= 0 || item.getTargetSetId() <= 0
                    || item.getSourceRole() <= 0 || item.getBudgetId() <= 0 || item.getWindowId() <= 0)
                throw new IllegalArgumentException("Invalid plan item");
        }
        if (items.stream().noneMatch(PlanItem::getRequired))
            throw new IllegalArgumentException("No required items");
    }
}
