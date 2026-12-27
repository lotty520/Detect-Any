package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static com.detectany.engine.RuntimeFacts.*;

/** Offline C7-C9 parity. Local suffixes and diagnostic values are outside the strategy. */
public final class RuntimeStrategy {
    private RuntimeStrategy() {}

    public enum Status { OK, DEGRADED, BLOCKED }

    public static final class Match {
        public final String id, grade, category, framework;
        /** Local symbol or path/keyword position. Zero for a fixed rule. */
        public final int slot;
        /** One-based primary mapping keyword, or zero if independent. */
        public final int sameMappingAs;
        public final boolean rootEvidence;

        private Match(String id, String grade, String category, String framework, int slot, int origin, boolean root) {
            this.id = id;
            this.grade = grade;
            this.category = category;
            this.framework = framework;
            this.slot = slot;
            this.sameMappingAs = origin;
            this.rootEvidence = root;
        }
    }

    public static final class Result {
        public final Status status;
        public final List<Match> matches;

        private Result(Status status, List<Match> rows) {
            this.status = status;
            this.matches = Collections.unmodifiableList(rows);
        }
    }

    private static Match hook(String id, int slot) {
        return new Match(id, "A", "HOOK", null, slot, 0, false);
    }

    public static Result integrity(Integrity facts) {
        List<Match> rows = new ArrayList<>();
        if (facts.state != CodeState.LOCATED) {
            return new Result(facts.state == CodeState.FAILED ? Status.BLOCKED : Status.DEGRADED, rows);
        }
        for (int i = 0; i < facts.entries.size(); i++) {
            if (facts.entries.get(i) == Entry.DIFFERENT) rows.add(hook("integrity.prologue", i + 1));
        }
        for (Slot slot : facts.slots) {
            if (slot.target == Target.ANONYMOUS) rows.add(hook("integrity.got_anon", slot.symbol));
            if (slot.target == Target.DIFFERENT) rows.add(hook("integrity.got_hooked", slot.symbol));
        }
        return new Result(Status.OK, rows);
    }

    private static final String[] LABELS = {"magisk", "ksu_file", "lsposed"};

    public static Result behavior(Behavior facts) {
        List<Match> rows = new ArrayList<>();
        if (facts.failed) return new Result(Status.BLOCKED, rows);
        for (boolean exact : facts.descriptors) {
            rows.add(new Match("behavior.ksu_supercall", "B", "ROOT_KERNEL", "ksu", 0, 0,
                exact && facts.channel == Channel.COMPLETE));
        }
        if (facts.reply == Reply.MATCH || facts.reply == Reply.MATCH_WITH_ERROR) {
            rows.add(new Match("behavior.apatch_supercall", "B", "ROOT_KERNEL", "apatch", 0, 0,
                facts.reply == Reply.MATCH));
        }
        if (facts.legacy == Legacy.OTHER) {
            rows.add(new Match("behavior.legacy_prctl", "C", "ROOT_KERNEL", "ksu", 0, 0, false));
        }
        for (int i = 0; i < facts.labels.size(); i++) {
            if (facts.labels.get(i) == Label.DENIED) {
                rows.add(new Match("behavior.selinux_label." + LABELS[i], "B", i == 2 ? "HOOK" : "ROOT_KERNEL",
                    LABELS[i], 0, 0, false));
            }
        }
        if (facts.bridge == Bridge.STICKY) {
            rows.add(new Match("behavior.nativebridge_sticky", "B", "ZYGISK", null, 0, 0, false));
        }
        for (int i = 0; i < facts.comparisons.size(); i++) {
            Comparison relation = facts.comparisons.get(i);
            if (relation != Comparison.UNAVAILABLE && relation != Comparison.SAME) {
                rows.add(hook("behavior.triple_diff", i + 1));
            }
        }
        return new Result(Status.OK, rows);
    }

    private static Match process(String id, String framework, int slot, int origin) {
        return new Match(id, "B", "INSTRUMENTATION", framework, slot, origin, false);
    }

    public static Result instrument(Instrument facts) {
        List<Match> rows = new ArrayList<>();
        if (facts.failed) return new Result(Status.BLOCKED, rows);
        // A keyword is shared only if every matching row already has a primary keyword.
        int[] primary = new int[facts.masks.size()];
        int[] owners = new int[7];
        for (int i = 0; i < owners.length; i++) {
            int first = -1;
            boolean independent = false;
            for (int row = 0; row < primary.length; row++) {
                if ((facts.masks.get(row) & (1 << i)) == 0) continue;
                if (first < 0) first = primary[row];
                if (primary[row] == 0) {
                    independent = true;
                    primary[row] = i + 1;
                }
            }
            if (first < 0) continue;
            int shared = independent ? 0 : first;
            owners[i] = independent ? i + 1 : shared;
            rows.add(new Match("frida.maps", "B", i < 5 ? "INSTRUMENTATION" : "OVERLAY_INJECTION",
                i < 5 ? "frida" : "modmenu", i + 1, shared, false));
        }
        for (int i = 0; i < 2; i++) {
            if ((facts.threads & (1 << i)) != 0) rows.add(process("frida.thread", "frida", i + 1, 0));
        }
        if (facts.regions >= 2 || facts.bytes >= 16384) rows.add(process("frida.rwx.anon_clusters", null, 0, 0));
        if (facts.external != 0) {
            int shared = facts.external == 1 ? 0 : owners[facts.external - 2];
            rows.add(process("frida.external_mapping", null, 0, shared));
        }
        if (facts.glib == 3) rows.add(process("frida.glib_threads", null, 0, 0));
        if (facts.transport != Transport.NONE) rows.add(process("frida.dbus", "frida", 0, 0));

        boolean unavailable = rows.isEmpty();
        boolean reduced = false;
        for (Quality q : facts.quality) {
            unavailable &= q == Quality.UNAVAILABLE || q == Quality.NOT_PLANNED;
            reduced |= q == Quality.UNAVAILABLE || q == Quality.PARTIAL;
        }
        return new Result(unavailable ? Status.BLOCKED : reduced ? Status.DEGRADED : Status.OK, rows);
    }
}
