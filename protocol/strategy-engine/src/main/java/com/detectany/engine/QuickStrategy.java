package com.detectany.engine;

import java.util.*;
import static com.detectany.engine.AcceptedFacts.*;
import static com.detectany.engine.AcceptedFacts.Field.*;

/** Offline Android L1. The snapshot is selected by the trusted host before evaluation. */
public final class QuickStrategy implements StrategyEngine<QuickStrategy.Snapshot> {
    public enum Snapshot { ANDROID_V26_RULES_4, LEGACY_COVERAGE_REPLAY }
    private static final String[] PATHS = {
        "path.frida.server", "path.frida.hkuda", "path.frida.florida", "path.frida.gadget"
    };

    @Override public DecisionResult evaluate(AcceptedFacts input, Snapshot snapshot) {
        if (snapshot == null || input.configVersion != 1
            || input.registryVersion != 1 || input.planVersion != 1) throw new IllegalArgumentException("Snapshot");
        List<Evidence> evidence = new ArrayList<>();
        Item initial = null, pairs = null, boot = null;
        for (Item item : input.items) {
            switch (item.capability) {
                case 1: paths(item, evidence); break;
                case 2: initial = item; break;
                case 3: pairs = item; break;
                case 4: boot = item; break;
                default: throw new IllegalArgumentException("Unsupported scope");
            }
        }
        if (initial != null && !initial.facts.isEmpty()) properties(initial, pairs, boot, evidence);
        Coverage coverage = input.coverage;
        if (snapshot == Snapshot.LEGACY_COVERAGE_REPLAY && !input.unplanned) {
            // A completed quick property scan historically reports OK even for unresolved keys.
            // Never promote malformed, missing or timed-out data.
            coverage = Coverage.COMPLETE;
            for (Item item : input.items) {
                if (!item.required || item.capability != 1 && item.progress == 3 &&
                    (item.status == Status.PARTIAL || item.status == Status.FAILED && item.reason == 21)) continue;
                if (item.coverage.compareTo(coverage) > 0) coverage = item.coverage;
            }
        }
        return Scoring.decide(input.scanId(), coverage, input.hasEvidenceInput, evidence);
    }

    private static Evidence trace(Item item, Fact f, String id, String grade, String category,
                                  String framework, int code) {
        List<Long> refs = new ArrayList<>();
        refs.add(((long)item.id << 32) | f.observation);
        refs.addAll(f.references);
        return new Evidence(item.capability == 1 ? 1 : 3, id, grade, category, framework, code, refs);
    }

    private static void paths(Item item, List<Evidence> out) {
        for (Fact f : item.facts) {
            String target = PATHS[f.target - 1];
            int n = f.values.get(NATIVE_DELTA), j = f.values.get(JAVA_DELTA);
            // Only comparable mismatches from registry v1 are eligible.
            if (n == 2 || n == 3 || n == 4)
                out.add(trace(item, f, "triple.svc_libc." + target, "A", "HOOK", null, 201));
            if (j == 2 || j == 5)
                out.add(trace(item, f, "triple.java_native." + target, "B", "HOOK", null, 201));
            if (f.values.get(DIRECT) == 1)
                out.add(trace(item, f, target, "B", "INSTRUMENTATION", "frida", 203));
        }
    }

    private static final String[] PAIRS = {"fingerprint", "incremental", "tags", "model", "device", "brand"};

    private static boolean hit(Fact predicate) {
        return predicate != null && predicate.values.get(PREDICATE_RESULT) == 1;
    }

    private static void properties(Item initial, Item pairs, Item boot, List<Evidence> out) {
        Map<Integer, Fact> byId = new HashMap<>();
        for (Fact f : initial.facts) byId.put(f.observation, f);
        Fact bridge = byId.get(101);
        if (hit(bridge)) out.add(trace(initial, bridge, "prop.riru_bridge", "C", "HOOK", null, 201));
        List<Long> residues = new ArrayList<>();
        for (int target = 3; target <= 5; target++) {
            Fact f = byId.get(target);
            if (f.values.get(MATCH) != 1 || f.values.get(COMPLETENESS) != 1) continue;
            if (target == 3) out.add(trace(initial, f, "prop.zygisk_denylists", "B", "ROOT_USERSPACE", "zygisknext", 202));
            if (target == 4) out.add(trace(initial, f, "prop.magisk_version", "B", "ROOT_USERSPACE", "magisk", 102));
            if (target == 5) out.add(trace(initial, f, "prop.kcmdline_loaded", "C", "ROOT_KERNEL", null, 101));
            if (target != 5) residues.add(((long)initial.id << 32) | target);
        }
        if (pairs != null) for (Fact f : pairs.facts) {
            if (Integer.valueOf(2).equals(f.values.get(RELATION)))
                out.add(trace(pairs, f, "prop.build_pair." + PAIRS[f.target - 1], "C", "ATTESTATION_SPOOF", "pif", 106));
        }
        if (boot != null && !boot.facts.isEmpty() && !residues.isEmpty()) {
            Fact second = boot.facts.get(1);
            // Only a completed null read (v1 NO_VALUE) permits fallback.
            boolean fallback = second.values.get(STATE) == 4;
            Fact used = fallback ? boot.facts.get(0) : second;
            if (used.values.get(BOOT_STATE) == 1) {
                List<Long> refs = new ArrayList<>();
                refs.add(((long)boot.id << 32) | 2);
                if (fallback) refs.add(((long)boot.id << 32) | 1);
                refs.addAll(residues);
                out.add(new Evidence(3, "prop.verified_boot_lie", "A", "ANTI_DETECT_PRESENT", null, 103, refs));
            }
        }
        Fact tags = byId.get(102);
        if (hit(tags)) out.add(trace(initial, tags, "prop.test_keys", "C", "ROOT_USERSPACE", null, 107));
    }
}
