package com.detectany.engine;

import java.util.List;
import java.util.Objects;

/** Only the local Android L2 profile supplies target identities. */
public final class FullFacts {
    private FullFacts() {}

    public enum Kind { PATH, MODULE, EXECUTABLE, APP_PATH, PROPERTY }

    public static final class Target {
        public final String id, grade, category, framework;
        public final Kind kind;
        public Target(String id, String grade, String category, String framework, Kind kind) {
            this.id = Objects.requireNonNull(id);
            this.grade = Objects.requireNonNull(grade);
            this.category = Objects.requireNonNull(category);
            this.framework = framework;
            this.kind = Objects.requireNonNull(kind);
        }
    }

    public static final class Paths {
        public final List<Target> targets;
        public final List<Integer> states;
        Paths(List<Target> targets, List<Integer> states) {
            this.targets = AcceptedFacts.immutable(targets);
            this.states = AcceptedFacts.immutable(states);
        }
    }

    public static final class Properties {
        public final List<Target> targets;
        public final List<Boolean> predicates;
        public final List<Integer> pairs, areas;
        public final int boot;
        public final boolean residue, debug, testKeys;
        Properties(List<Target> targets, List<Boolean> predicates, List<Integer> pairs, List<Integer> areas,
                   int boot, boolean residue, boolean debug, boolean testKeys) {
            this.targets = AcceptedFacts.immutable(targets);
            this.predicates = AcceptedFacts.immutable(predicates);
            this.pairs = AcceptedFacts.immutable(pairs);
            this.areas = AcceptedFacts.immutable(areas);
            this.boot = boot;
            this.residue = residue;
            this.debug = debug;
            this.testKeys = testKeys;
        }
    }
}
