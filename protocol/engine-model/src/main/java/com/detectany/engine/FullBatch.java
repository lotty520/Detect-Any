package com.detectany.engine;

import java.util.*;
import static com.detectany.engine.AcceptedFacts.Status;

/** Admitted L2 inputs, including explicit gaps. No wire buffers or Android objects. */
public final class FullBatch {
    public enum Source {
        PATHS(1, FullFacts.Paths.class), MOUNTS(2, MountLayoutFacts.class),
        PROPERTIES(3, FullFacts.Properties.class), ENDPOINTS(4, EndpointFacts.class),
        APPS(5, AppFacts.class), MEMORY(6, MemoryFacts.class),
        CODE(7, RuntimeFacts.Integrity.class), BEHAVIOR(8, RuntimeFacts.Behavior.class),
        INSTRUMENT(9, RuntimeFacts.Instrument.class), VIRTUAL(10, PlatformFacts.Virtual.class),
        POSTURE(11, PlatformFacts.Posture.class), SCREEN(12, PlatformFacts.Screen.class),
        GUARD(100, PlatformFacts.Guard.class);

        public final int key;
        final Class<?> type;
        Source(int key, Class<?> type) { this.key = key; this.type = type; }
    }

    /** Issued out of band. A configuration number denotes one exact set of ordered tables and gates. */
    public static final class Profile {
        public final int configuration;
        public final List<FullFacts.Target> paths, properties;
        public final MountLayoutFacts.Profile mounts;
        public final String registration, framework;
        public final EndpointFacts.Profile endpoints;
        public final AppFacts.Profile apps;

        public Profile(int configuration, List<FullFacts.Target> paths, List<FullFacts.Target> properties,
                       MountLayoutFacts.Profile mounts, String registration, String framework,
                       EndpointFacts.Profile endpoints, AppFacts.Profile apps) {
            if (configuration <= 0 || paths.isEmpty() || paths.size() > 256 || properties.size() > 64 ||
                registration == null || registration.isEmpty() || registration.equals("mount.too_clean"))
                throw new IllegalArgumentException("Invalid L2 profile");
            this.configuration = configuration;
            this.paths = AcceptedFacts.immutable(paths);
            this.properties = AcceptedFacts.immutable(properties);
            for (FullFacts.Target t : this.paths) {
                if (t.kind == FullFacts.Kind.PROPERTY) throw new IllegalArgumentException("Path profile");
            }
            for (FullFacts.Target t : this.properties) {
                if (t.kind != FullFacts.Kind.PROPERTY) throw new IllegalArgumentException("Property profile");
            }
            this.mounts = Objects.requireNonNull(mounts);
            this.registration = registration;
            this.framework = framework;
            this.endpoints = Objects.requireNonNull(endpoints);
            this.apps = Objects.requireNonNull(apps);
        }
    }

    static final class Item {
        final Object facts;
        final List<Integer> groups, domains;
        final List<Boolean> shared;
        Item(Source source, Object facts, List<Integer> groups, List<Integer> domains, List<Boolean> shared) {
            this.facts = source.type.cast(Objects.requireNonNull(facts));
            this.groups = AcceptedFacts.immutable(groups);
            this.domains = AcceptedFacts.immutable(domains);
            this.shared = AcceptedFacts.immutable(shared);
        }
    }

    private final byte[] scan;
    final Profile profile;
    final Map<Source, Item> items;
    public final Map<Source, Status> gaps;
    public final boolean unplanned;

    FullBatch(byte[] scan, Profile profile, EnumMap<Source, Item> items,
              EnumMap<Source, Status> gaps, boolean unplanned) {
        this.scan = scan.clone();
        this.profile = profile;
        this.items = Collections.unmodifiableMap(new EnumMap<>(items));
        this.gaps = Collections.unmodifiableMap(new EnumMap<>(gaps));
        this.unplanned = unplanned;
    }

    public byte[] scanId() { return scan.clone(); }
}
