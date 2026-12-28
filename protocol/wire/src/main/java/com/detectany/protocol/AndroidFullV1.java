package com.detectany.protocol;

import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.v1.*;
import java.util.*;
import static com.detectany.protocol.Contract.*;
import static com.detectany.protocol.Contract.Error.PLAN;

/** Explicit Android L2 test profile. Numeric allocation is local to registry version 2. */
public final class AndroidFullV1 {
    private AndroidFullV1() {}

    public static final int SCENARIO = 2;
    public static final PlatformContext PLATFORM = AndroidQuickV1.PLATFORM;

    public enum Slot {
        PATHS(1), MOUNTS(2), PROPERTIES(3), ENDPOINTS(4), APPS(5), MEMORY(6),
        CODE(7), BEHAVIOR(8), INSTRUMENT(9), VIRTUAL(10), POSTURE(11), SCREEN(12), GUARD(100);
        public final PlanItem item;
        Slot(int id) {
            int type = 100 + id;
            item = PlanItem.newBuilder().setItemId(id).setCollectorId(type).setCapabilityId(type)
                .setImplementationVersion(1).setSchemaId(type).setSchemaVersion(1).setRequired(true)
                .setSourceRole(type).setTargetSetId(type).setBudgetId(2).setWindowId(1).build();
        }
    }

    public static final List<PlanItem> ITEMS;
    static {
        List<PlanItem> items = new ArrayList<>();
        for (Slot slot : Slot.values()) items.add(slot.item);
        ITEMS = Collections.unmodifiableList(items);
    }

    private static void canonical(List<Integer> refs, int count) {
        require(refs.size() == count, Contract.Error.MALFORMED);
        for (int i = 0; i < count; i++) {
            int first = refs.get(i);
            require(first > 0 && first <= i + 1 && refs.get(first - 1) == first, Contract.Error.MALFORMED);
        }
    }

    /** Only equality classes are representable. A group must point directly at its first occurrence. */
    public static void checkGroups(Slot slot, BoundSample body, int count) {
        int mounts = slot == Slot.MOUNTS ? count : 0;
        int services = slot == Slot.POSTURE ? count : 0;
        canonical(body.getGroupsList(), mounts + services);
        canonical(body.getDomainsList(), services);
        require(body.getSharedCount() == mounts, Contract.Error.MALFORMED);
        for (int i = 0; i < services; i++)
            require(body.getDomains(i) == body.getDomains(body.getGroups(i) - 1), Contract.Error.MALFORMED);
        for (int i = 0; i < mounts; i++)
            require(body.getShared(i) == body.getShared(body.getGroups(i) - 1), Contract.Error.MALFORMED);
    }

    public static PlanRef plan(int configuration) {
        require(configuration > 0, PLAN);
        return PlanRef.newBuilder().setPlanId(2).setPlanVersion(1)
            .setRegistryVersion(2).setConfigVersion(configuration).build();
    }

    public static void authorize(int configuration, SessionGrant grant, long now) {
        authorize(plan(configuration), ITEMS, grant, now);
    }

    static void authorize(PlanRef expected, List<PlanItem> items, SessionGrant grant, long now) {
        require(expected.equals(grant.getPlan()) && grant.getItemsCount() == items.size()
            && new HashSet<>(grant.getItemsList()).containsAll(items), PLAN);
        require(grant.getSessionId().size() == 16 && grant.getScanId().size() == 16 &&
            grant.getChallenge().size() == 32 && grant.getIssuedAtMs() > 0 &&
            now >= grant.getIssuedAtMs() && now < grant.getExpiresAtMs() &&
            grant.getExpiresAtMs() <= 9007199254740991L &&
            grant.getDeadlineMs() > 0 && grant.getDeadlineMs() <= 60000 &&
            grant.getDeadlineMs() <= grant.getExpiresAtMs() - grant.getIssuedAtMs() &&
            now - grant.getIssuedAtMs() < grant.getDeadlineMs(), PLAN);
    }
}
