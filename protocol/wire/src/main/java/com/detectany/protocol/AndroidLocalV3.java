package com.detectany.protocol;

import com.detectany.protocol.AndroidFullV1.Slot;
import com.detectany.protocol.platformtrial.FullProperties;
import com.detectany.protocol.v1.*;
import java.util.*;
import static com.detectany.protocol.Contract.Error.*;
import static com.detectany.protocol.Contract.require;

/** In-process only. Keep the offline app slot and explicitly version the property sample. */
public final class AndroidLocalV3 {
    private AndroidLocalV3() {}
    public static final PlanRef VERSION = AndroidFullV1.plan(2601).toBuilder().setPlanVersion(3).build();
    public static final List<PlanItem> ITEMS;
    static {
        List<PlanItem> items = new ArrayList<>();
        for (Slot s : Slot.values()) {
            items.add(s == Slot.PROPERTIES ? s.item.toBuilder().setSchemaVersion(2).build() : s.item);
        }
        ITEMS = Collections.unmodifiableList(items);
    }

    public static void authorize(SessionGrant grant, long now) {
        AndroidFullV1.authorize(VERSION, ITEMS, grant, now);
    }

    public static FullProperties properties(byte[] bytes) {
        FullProperties p = Wire.fullProperties(bytes, true);
        require(p.getVersion() == 2 && p.getPredicatesCount() == 5 && p.getPairsCount() == 6, PLAN);
        int next = 0;
        for (int row : p.getAreasList()) {
            int group = row >>> 2;
            require((row & 3) != 0 && group <= next, MALFORMED);
            if (group == next) next++;
        }
        return p;
    }

    public static ItemCoverage coverage(FullAvailability a) {
        return ItemCoverage.newBuilder().setProgress(Progress.FINISHED).setPlanned(a.planned)
            .setAttempted(a.planned).setResolved(a.resolved).build();
    }
}
