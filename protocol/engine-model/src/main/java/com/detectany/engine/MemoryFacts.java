package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Local C6 relationships. No address, path, library name or cross-scan identifier. */
public final class MemoryFacts {
    public enum Visibility { FAILED, UNAVAILABLE, INVISIBLE, VISIBLE }
    public enum Role { ANCHOR, ENGINE, BRIDGE }

    public static final class Label {
        public final int backing, fragment;
        Label(int backing, int fragment) { this.backing = backing; this.fragment = fragment; }
    }

    public static final class Source {
        public final Role role;
        public final int root;
        Source(Role role, int root) { this.role = role; this.root = root; }
    }

    public final Visibility visibility;
    public final int mappings, execAnon, loaders, dirty, descriptors, uncovered, target;
    public final boolean smapsRead, reviewed;
    public final List<Label> labels;
    public final List<Source> sources;

    MemoryFacts(Visibility visibility, int mappings, int execAnon, boolean smapsRead, int loaders,
                int dirty, int descriptors, int uncovered, List<Label> labels,
                boolean reviewed, int target, List<Source> sources) {
        this.visibility = visibility;
        this.mappings = mappings;
        this.execAnon = execAnon;
        this.smapsRead = smapsRead;
        this.loaders = loaders;
        this.dirty = dirty;
        this.descriptors = descriptors;
        this.uncovered = uncovered;
        this.labels = Collections.unmodifiableList(new ArrayList<>(labels));
        this.reviewed = reviewed;
        this.target = target;
        this.sources = Collections.unmodifiableList(new ArrayList<>(sources));
    }
}
