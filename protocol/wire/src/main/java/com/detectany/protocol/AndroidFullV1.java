package com.detectany.protocol;

import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.v1.*;
import java.util.*;
import static com.detectany.protocol.Contract.*;

/** Stable Android field identifiers. Only AndroidOnlineV2 registers full submissions. */
public final class AndroidFullV1 {
    private AndroidFullV1() {}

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

}
