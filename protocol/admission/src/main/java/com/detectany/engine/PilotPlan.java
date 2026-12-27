package com.detectany.engine;

import com.detectany.protocol.v1.*;
import com.detectany.protocol.AndroidQuickV1;
import com.google.protobuf.ByteString;
import java.util.*;

import static com.detectany.protocol.Contract.Error.PLAN;
import static com.detectany.protocol.Contract.require;

/** Fixed, trusted test configuration. Never build this from an incoming frame. */
public final class PilotPlan {
    public static final int PATH = AndroidQuickV1.PATH, TARGET = AndroidQuickV1.TARGET,
        PAIR = AndroidQuickV1.PAIR, BOOT = AndroidQuickV1.BOOT;
    public static final PlatformContext PLATFORM = AndroidQuickV1.PLATFORM;
    public static final PlanRef VERSION = AndroidQuickV1.VERSION;

    public final ByteString request;
    public final SessionGrant grant;
    public final long timeMs;
    final Map<Integer, PlanItem> byCapability;
    final Set<Integer> platformLimits;

    public PilotPlan(ByteString request, SessionGrant grant, long timeMs, Set<Integer> platformLimits) {
        require(request.size() == 16 && grant.getSessionId().size() == 16 && grant.getScanId().size() == 16
            && grant.getChallenge().size() == 32 && grant.getPlan().equals(VERSION)
            && grant.hasIssuedAtMs() && grant.getIssuedAtMs() >= 1 && timeMs >= grant.getIssuedAtMs()
            && timeMs < grant.getExpiresAtMs() && grant.getExpiresAtMs() <= 9007199254740991L
            && grant.getDeadlineMs() > 0 && grant.getDeadlineMs() <= 60000
            && grant.getDeadlineMs() <= grant.getExpiresAtMs() - grant.getIssuedAtMs()
            && grant.getItemsCount() <= 32, PLAN);
        Set<Integer> ids = new HashSet<>();
        Map<Integer, PlanItem> caps = new HashMap<>();
        boolean required = false;
        for (PlanItem p : grant.getItemsList()) {
            int cap = p.getCapabilityId();
            require(p.getItemId() > 0 && ids.add(p.getItemId()) && caps.put(cap, p) == null
                && p.hasRequired() && p.getSchemaVersion() > 0 && p.getSchemaId() > 0, PLAN);
            // Future schemas are retained only to report coverage, never interpreted as v1.
            PlanItem expected = item(p.getItemId(), cap, p.getRequired()).toBuilder()
                .setSchemaVersion(p.getSchemaVersion()).setSchemaId(p.getSchemaId()).build();
            require(p.equals(expected), PLAN);
            required |= p.getRequired();
        }
        require(required && ids.containsAll(platformLimits) && (!caps.containsKey(PAIR) || caps.containsKey(TARGET)), PLAN);
        this.request = request;
        this.grant = grant;
        this.timeMs = timeMs;
        this.platformLimits = Collections.unmodifiableSet(new HashSet<>(platformLimits));
        this.byCapability = Collections.unmodifiableMap(caps);
    }

    public static PlanItem item(int id, int cap, boolean required) {
        return AndroidQuickV1.item(id, cap, required);
    }

    static int planned(int capability) {
        switch (capability) {
            case PATH: return 4;
            case TARGET: return 16;
            case PAIR: return 6;
            case BOOT: return 1;
            default: throw new IllegalArgumentException("Unknown capability");
        }
    }
}
