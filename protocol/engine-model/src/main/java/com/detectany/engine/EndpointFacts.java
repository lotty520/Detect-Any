package com.detectany.engine;

import java.util.*;

/** Single-round C4 observations bound to a trusted ordered signature snapshot. */
public final class EndpointFacts {
    public enum Table { RESTRICTED, READ_FAILED, READ }
    public enum Relation { NONE, EXACT, ABSTRACT, SUFFIX }
    public enum FileState { PRESENT, ABSENT, INACCESSIBLE }

    public static final class Target {
        public final String id, grade, category, framework;
        public final boolean file;

        public Target(String id, String grade, String category, String framework, boolean file) {
            if (id == null || id.isEmpty() || !"C".equals(grade) || category == null || category.isEmpty()) {
                throw new IllegalArgumentException("Invalid endpoint target");
            }
            this.id = id;
            this.grade = grade;
            this.category = category;
            this.framework = framework;
            this.file = file;
        }
    }

    public static final class Profile {
        public final List<Target> targets;
        public final int fileCount;
        public final boolean tableAllowed;

        public Profile(List<Target> targets, boolean tableAllowed) {
            if (targets == null || targets.isEmpty() || targets.size() > 32) {
                throw new IllegalArgumentException("Invalid endpoint count");
            }
            this.targets = Collections.unmodifiableList(new ArrayList<>(targets));
            this.tableAllowed = tableAllowed;
            int files = 0;
            Set<String> ids = new HashSet<>();
            for (Target target : this.targets) {
                if (target == null || !ids.add(target.id)) throw new IllegalArgumentException("Invalid target order");
                if (target.file) files++;
            }
            this.fileCount = files;
        }
    }

    public final Profile profile;
    public final Table table;
    public final List<Relation> relations;
    public final List<FileState> files;

    EndpointFacts(Profile profile, Table table, List<Relation> relations, List<FileState> files) {
        this.profile = profile;
        this.table = table;
        this.relations = Collections.unmodifiableList(new ArrayList<>(relations));
        this.files = Collections.unmodifiableList(new ArrayList<>(files));
    }
}
