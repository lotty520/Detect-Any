package com.detectany.engine;

import java.util.*;

/** Offline only. Targets are trusted host inputs, never supplied by the sample. */
public final class AppFacts {
    public enum State { UNCONFIGURED, COMPLETE, FAILED }
    public enum Mode { NAME, PIN, CONTENT }
    public enum Grade { A, B, C }
    public enum Relation {
        NOT_OBSERVED(null), VISIBLE(Mode.NAME), PIN_UNAVAILABLE(Mode.PIN), PIN_DIFFERENT(Mode.PIN),
        PIN_EQUAL(Mode.PIN), CONTENT_UNCONFIRMED(Mode.CONTENT), CONTENT_PRESENT(Mode.CONTENT);

        public final Mode mode;
        Relation(Mode mode) { this.mode = mode; }
    }

    public static final class Target {
        public final String id, category, framework;
        public final Grade grade;
        public final Mode mode;

        public Target(String id, String category, String framework, Grade grade, Mode mode) {
            if (id == null || !id.startsWith("app.") || id.length() == 4 || category == null || category.isEmpty()
                    || framework == null || framework.isEmpty() || grade == null || mode == null) {
                throw new IllegalArgumentException("Invalid application target");
            }
            this.id = id;
            this.category = category;
            this.framework = framework;
            this.grade = grade;
            this.mode = mode;
        }
    }

    public static final class Profile {
        public final List<Target> targets;

        public Profile(List<Target> targets) {
            if (targets == null || targets.size() > 64) throw new IllegalArgumentException("Invalid target count");
            this.targets = Collections.unmodifiableList(new ArrayList<>(targets));
            Set<String> ids = new HashSet<>();
            for (Target target : this.targets) {
                if (target == null || !ids.add(target.id)) throw new IllegalArgumentException("Invalid application profile");
            }
        }
    }

    public final Profile profile;
    public final State state;
    public final List<Relation> relations;

    AppFacts(Profile profile, State state, List<Relation> relations) {
        this.profile = profile;
        this.state = state;
        this.relations = Collections.unmodifiableList(new ArrayList<>(relations));
    }
}
