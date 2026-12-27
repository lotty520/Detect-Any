package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** v26 C2 offline parity. An empty list is never a device verdict. */
public final class MountStrategy {
    private static final String[] PARTITIONS = {"/", "/data", "/system", "/vendor", "/product"};
    public static final Match LOW_COUNT = new Match("mount.too_clean", "B", "ANTI_DETECT_PRESENT", null);
    public final Match registered;

    /** Bind the approved signature identity on the host, outside the sample. */
    public MountStrategy(String registrationId, String framework) {
        if (registrationId == null || registrationId.isEmpty() || registrationId.equals(LOW_COUNT.id)) {
            throw new IllegalArgumentException("Invalid registration rule");
        }
        registered = new Match(registrationId, "B", "ROOT_KERNEL", framework);
    }

    public static final class Match {
        public final String id, grade, category, framework;
        public final boolean rootEvidence;
        /** One-based position in the local overlay list. Zero for static rule IDs. */
        public final int overlaySlot;

        Match(String id, String grade, String category, String framework) {
            this(id, grade, category, framework, false, 0);
        }

        Match(String id, String grade, String category, String framework, boolean rootEvidence, int overlaySlot) {
            this.id = id;
            this.grade = grade;
            this.category = category;
            this.framework = framework;
            this.rootEvidence = rootEvidence;
            this.overlaySlot = overlaySlot;
        }
    }

    /** The trusted caller selects a same-model minimum. Null disables only the count comparison. */
    public List<Match> evaluate(MountFacts facts, Integer minimum) {
        return evaluate(facts, minimum, null, null);
    }

    public List<Match> evaluateRound(MountRoundFacts round) {
        return evaluate(round.sample, round.profile.minimum, round, null);
    }

    public List<Match> evaluateLayout(MountLayoutFacts layout) {
        return evaluate(layout.round.sample, layout.round.profile.minimum, layout.round, layout);
    }

    private List<Match> evaluate(MountFacts facts, Integer minimum, MountRoundFacts round, MountLayoutFacts layout) {
        Objects.requireNonNull(facts);
        if (minimum != null && (minimum <= 0 || minimum > 65535)) {
            throw new IllegalArgumentException("Invalid mount baseline");
        }
        List<Match> matches = new ArrayList<>(2);
        if (layout != null) MountLayoutRules.declarations(layout, matches);
        if (facts.view == MountFacts.View.COMPLETE && facts.count != null
                && minimum != null && facts.count < minimum) {
            matches.add(LOW_COUNT);
        }
        if (round != null) {
            for (int i = 0; i < round.devices.size(); i++) {
                if (round.devices.get(i) != MountRoundFacts.Relation.DIFFERENT) continue;
                matches.add(new Match("mount.stdev_deviation." + round.profile.deviceTargets.get(i),
                    "C", "ROOT_USERSPACE", null));
            }
            if (layout != null) MountLayoutRules.views(layout, matches);
            for (Map.Entry<Integer, MountRoundFacts.Relation> entry : round.partitions.entrySet()) {
                if (entry.getValue() != MountRoundFacts.Relation.DIFFERENT) continue;
                // Rebuild the legacy unsigned rule suffix from the host's approved slot table.
                long suffix = PARTITIONS[entry.getKey() - 1].hashCode() & 0xffffffffL;
                matches.add(new Match("mount.fstype_cross." + suffix, "B", "ROOT_KERNEL", null));
            }
        }
        if (facts.registration == MountFacts.Registration.PRESENT) matches.add(registered);
        if (round != null) {
            for (int slot : round.caSlots) {
                String profile = round.profile.caProfiles.get(slot - 1);
                matches.add(new Match("system_ca." + profile, "C", "NETWORK_MITM", profile));
            }
        }
        return Collections.unmodifiableList(matches);
    }
}
