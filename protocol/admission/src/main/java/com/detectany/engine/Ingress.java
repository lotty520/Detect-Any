package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.Limits;
import com.detectany.protocol.Wire;
import com.detectany.protocol.v1.*;
import java.util.*;

import static com.detectany.engine.AcceptedFacts.*;
import static com.detectany.engine.PilotPlan.*;
import static com.detectany.protocol.Contract.Error.MALFORMED;
import static com.detectany.protocol.Contract.require;

/** OP-FR-003. Resolve conflicts before validating dependent references. */
public final class Ingress {
    private Ingress() {}

    public static AcceptedFacts validate(byte[] bytes, PilotPlan plan) {
        Map<Integer, Wire.Block> blocks = Wire.submission(bytes, false, Limits.PILOT,
            plan.request, PLATFORM, plan.grant);
        Map<Integer, Item> accepted = new HashMap<>();
        Set<Integer> extra = new HashSet<>(blocks.keySet());
        // The pilot has one dependency: pair -> initial. Independent of block and plan order.
        for (int capability : new int[]{PATH, TARGET, BOOT, PAIR}) {
            PlanItem spec = plan.byCapability.get(capability);
            if (spec == null) continue;
            int id = spec.getItemId();
            extra.remove(id);
            Item item;
            if (!blocks.containsKey(id)) item = gap(spec, Status.MISSING);
            else if (blocks.get(id) == null) item = gap(spec, Status.INVALID);
            else if (spec.getSchemaVersion() != 1 || spec.getSchemaId() > 2) item = gap(spec, Status.UNKNOWN_TYPE);
            else {
                try {
                    require(spec.getSchemaId() == (capability == PATH ? 1 : 2), MALFORMED);
                    item = admit(spec, blocks.get(id), plan, accepted.get(TARGET));
                } catch (Contract.Rejection ex) {
                    if (ex.reason != MALFORMED) throw ex;
                    item = gap(spec, Status.INVALID);
                }
            }
            accepted.put(capability, item);
        }
        List<Item> ordered = new ArrayList<>();
        for (PlanItem item : plan.grant.getItemsList()) ordered.add(accepted.get(item.getCapabilityId()));
        PlanRef ref = plan.grant.getPlan();
        return new AcceptedFacts(plan.grant.getScanId().toByteArray(), ref.getPlanVersion(),
            ref.getConfigVersion(), ref.getRegistryVersion(), plan.timeMs, ordered, !extra.isEmpty());
    }

    private static Item gap(PlanItem spec, Status status) {
        return new Item(spec.getItemId(), spec.getCapabilityId(), spec.getSourceRole(), spec.getRequired(),
            status, Coverage.INCOMPLETE, 0, 0, null, Collections.emptyList());
    }

    private static Item admit(PlanItem spec, Wire.Block block, PilotPlan plan, Item initial) {
        ObservationBlock b = block.header;
        int cap = spec.getCapabilityId();
        ItemCoverage c = b.getCoverage();
        require(c.getPlanned() == planned(cap), MALFORMED);
        require(!c.hasPaths() || cap == PATH, MALFORMED);
        if (cap == PATH && c.getProgress() == Progress.FINISHED) require(c.hasPaths(), MALFORMED);
        PathCounts p = c.getPaths();
        Counts counts = new Counts(c.getPlanned(), c.hasAttempted() ? c.getAttempted() : null,
            c.hasResolved() ? c.getResolved() : null, c.hasPaths() ? p.getPresent() : null,
            c.hasPaths() ? p.getAbsent() : null, c.hasPaths() ? p.getInaccessible() : null,
            c.hasPaths() ? p.getFailed() : null);
        Status status = Status.valueOf(b.getStatus().name());
        Coverage coverage = Coverage.INCOMPLETE;
        List<Fact> facts = Collections.emptyList();
        if (status == Status.OK || status == Status.PARTIAL) {
            facts = cap == PATH ? Rows.paths(block.paths, p) :
                Rows.properties(block.properties, spec, c, plan.grant.getScanId(), initial);
            coverage = status == Status.OK ? Coverage.COMPLETE : Coverage.LIMITED;
        } else if (status == Status.UNSUPPORTED && plan.platformLimits.contains(spec.getItemId())) {
            coverage = Coverage.LIMITED;
        }
        return new Item(spec.getItemId(), cap, spec.getSourceRole(), spec.getRequired(), status,
            coverage, b.getReasonValue(), c.getProgressValue(), counts, facts);
    }
}
