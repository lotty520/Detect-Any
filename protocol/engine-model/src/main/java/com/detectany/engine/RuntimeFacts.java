package com.detectany.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Closed, immutable observations for the three Android runtime comparisons. */
public final class RuntimeFacts {
    private RuntimeFacts() {}

    public enum CodeState { FAILED, UNLOCATED, LOCATED }
    public enum Entry { UNAVAILABLE, EQUAL, DIFFERENT }
    public enum Target { UNAVAILABLE, UNRESOLVED, ANONYMOUS, NO_REFERENCE, EQUAL, DIFFERENT }
    public enum Abi { UNKNOWN, ARM32, ARM64 }
    public enum Channel { NO_RESULT, INCOMPLETE, COMPLETE }
    public enum Reply { UNKNOWN, UNSUPPORTED, GATED, DIFFERENT, ERROR, MATCH, MATCH_WITH_ERROR }
    public enum Legacy { SKIPPED, DEFAULT, OTHER }
    public enum Label { UNAVAILABLE, OTHER, DENIED }
    public enum Bridge { UNKNOWN, CLEAR, STICKY }
    public enum Comparison { UNAVAILABLE, SAME, FIELDS, EXISTENCE, ERRNO }
    public enum Quality { OK, UNAVAILABLE, PARTIAL, NOT_PLANNED, DEFAULT_ONLY }
    public enum Transport { NONE, DIRECT, UPGRADED }

    private static <T> List<T> freeze(List<T> source) {
        return Collections.unmodifiableList(new ArrayList<>(source));
    }

    public static final class Slot {
        public final int symbol;
        public final Target target;
        Slot(int symbol, Target target) { this.symbol = symbol; this.target = target; }
    }

    public static final class Integrity {
        public final CodeState state;
        public final List<Entry> entries;
        public final boolean relocations;
        public final List<Slot> slots;

        Integrity(CodeState state, List<Entry> entries, boolean relocations, List<Slot> slots) {
            this.state = state;
            this.entries = freeze(entries);
            this.relocations = relocations;
            this.slots = freeze(slots);
        }
    }

    public static final class Behavior {
        public final boolean failed;
        public final Abi abi;
        public final Channel channel;
        public final List<Boolean> descriptors;
        public final Reply reply;
        public final Legacy legacy;
        public final List<Label> labels;
        public final Bridge bridge;
        public final List<Comparison> comparisons;

        Behavior(boolean failed, Abi abi, Channel channel, List<Boolean> descriptors, Reply reply,
                 Legacy legacy, List<Label> labels, Bridge bridge, List<Comparison> comparisons) {
            this.failed = failed;
            this.abi = abi;
            this.channel = channel;
            this.descriptors = freeze(descriptors);
            this.reply = reply;
            this.legacy = legacy;
            this.labels = freeze(labels);
            this.bridge = bridge;
            this.comparisons = freeze(comparisons);
        }
    }

    public static final class Instrument {
        public final boolean failed;
        public final List<Quality> quality;
        public final List<Integer> masks;
        public final int threads, glib, regions, bytes, external;
        public final Transport transport;

        Instrument(boolean failed, List<Quality> quality, List<Integer> masks, int threads, int glib,
                   int regions, int bytes, int external, Transport transport) {
            this.failed = failed;
            this.quality = freeze(quality);
            this.masks = freeze(masks);
            this.threads = threads;
            this.glib = glib;
            this.regions = regions;
            this.bytes = bytes;
            this.external = external;
            this.transport = transport;
        }
    }
}
