package com.detectany.engine;

import java.util.*;

/** Trusted names never come from the sample. Keep slot order and the profile bound to this round. */
public final class MountRoundFacts {
    public enum Relation { SAME, DIFFERENT, READ_UNAVAILABLE, UNSUPPORTED }
    public enum Certificates { CA_UNCONFIGURED, CA_INCOMPLETE, CA_COMPLETE }

    public static final class Profile {
        public final Integer minimum;
        public final List<String> deviceTargets, caProfiles;

        public Profile(Integer minimum, List<String> devices, List<String> profiles) {
            if (minimum != null && (minimum <= 0 || minimum > 65535)) throw new IllegalArgumentException("Baseline");
            this.minimum = minimum;
            deviceTargets = copy(devices, 4);
            caProfiles = copy(profiles, 6);
            for (int i = 1; i < caProfiles.size(); i++) {
                if (caProfiles.get(i - 1).compareTo(caProfiles.get(i)) >= 0)
                    throw new IllegalArgumentException("CA order");
            }
        }

        private static List<String> copy(List<String> names, int limit) {
            if (names.size() > limit) throw new IllegalArgumentException("Target limit");
            List<String> copy = AcceptedFacts.immutable(names);
            Set<String> seen = new HashSet<>();
            for (String name : copy) {
                if (name == null || name.trim().isEmpty() || !seen.add(name))
                    throw new IllegalArgumentException("Target identity");
            }
            return copy;
        }
    }

    public final Profile profile;
    public final MountFacts sample;
    public final List<Relation> devices;
    public final Map<Integer, Relation> partitions;
    public final Certificates certificates;
    public final List<Integer> caSlots;

    MountRoundFacts(Profile profile, MountFacts sample, List<Relation> devices,
                    Map<Integer, Relation> partitions, Certificates certificates, List<Integer> caSlots) {
        this.profile = profile;
        this.sample = sample;
        this.devices = AcceptedFacts.immutable(devices);
        this.partitions = Collections.unmodifiableMap(new LinkedHashMap<>(partitions));
        this.certificates = certificates;
        this.caSlots = AcceptedFacts.immutable(caSlots);
    }
}
