package com.detectany.protocol;

import com.detectany.protocol.v1.*;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import static com.detectany.protocol.Contract.Error.PLAN;
import static com.detectany.protocol.Contract.require;

/** Public v1 identifiers only. No target text, policy or risk weights. */
public final class AndroidQuickV1 {
    private AndroidQuickV1() {}

    public static final int PATH = 1, TARGET = 2, PAIR = 3, BOOT = 4;
    public static final PlatformContext PLATFORM = PlatformContext.newBuilder()
        .setOsId(1).setRuntimeId(1).setSdkBuild(1).build();
    public static final PlanRef VERSION = PlanRef.newBuilder()
        .setPlanId(1).setPlanVersion(1).setConfigVersion(1).setRegistryVersion(1).build();

    /** Default grant order shared by the offline client and the Java profile. */
    public static final List<PlanItem> ITEMS = Collections.unmodifiableList(Arrays.asList(
        buildItem(11, PATH, true), buildItem(12, TARGET, true),
        buildItem(13, PAIR, true), buildItem(14, BOOT, true)));

    public static PlanItem item(int id, int cap, boolean required) {
        require(cap >= PATH && cap <= BOOT && id > 0, PLAN);
        PlanItem standard = ITEMS.get(cap - PATH);
        if (required && standard.getItemId() == id) return standard;
        return buildItem(id, cap, required);
    }

    private static PlanItem buildItem(int id, int cap, boolean required) {
        int schema = cap == PATH ? 1 : 2;
        return PlanItem.newBuilder().setItemId(id).setCollectorId(schema).setCapabilityId(cap)
            .setImplementationVersion(1).setSchemaId(schema).setSchemaVersion(1).setRequired(required)
            .setSourceRole(cap).setTargetSetId(cap).setBudgetId(1).setWindowId(1).build();
    }
}
