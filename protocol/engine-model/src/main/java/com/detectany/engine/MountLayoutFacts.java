package com.detectany.engine;

import java.util.List;
import java.util.Objects;

/** Closed, admitted layout relations and separately provisioned registration names. */
public final class MountLayoutFacts {
    public enum Source { OTHER, REGISTERED, LEGACY }
    public enum Layers { NONE, TRACE, BACKING, WRITABLE }

    public static final class Target {
        public final String framework, category;

        public Target(String framework, String category) {
            this.framework = name(framework);
            this.category = name(category);
        }
    }

    public static final class Profile {
        public final MountRoundFacts.Profile round;
        public final String provider, legacy;
        public final List<Target> targets;

        public Profile(MountRoundFacts.Profile round, String provider, String legacy, List<Target> targets) {
            this.round = Objects.requireNonNull(round);
            this.provider = name(provider);
            this.legacy = name(legacy);
            if (targets.size() > 16) throw new IllegalArgumentException("Too many compiler targets");
            this.targets = AcceptedFacts.immutable(targets);
            for (Target target : this.targets) Objects.requireNonNull(target);
        }
    }

    private static String name(String value) {
        if (value == null || value.trim().isEmpty()) throw new IllegalArgumentException("Missing binding");
        return value;
    }

    public static final class Overlay {
        public final Source source;
        public final Layers layers;
        public final boolean stockShape;

        Overlay(Source source, Layers layers, boolean stockShape) {
            this.source = source;
            this.layers = layers;
            this.stockShape = stockShape;
        }
    }

    public static final class Candidate {
        public final int slot;
        public final boolean corroborated;

        Candidate(int slot, boolean corroborated) {
            this.slot = slot;
            this.corroborated = corroborated;
        }
    }

    public final Profile profile;
    public final MountRoundFacts round;
    public final List<Overlay> overlays;
    public final List<Candidate> candidates;
    public final int sourceCount, debugCount;
    public final boolean caDirectory, pair, layoutPoint, shapeConfirmed, etcDeclared, overlayConfirmed;

    MountLayoutFacts(Profile profile, MountRoundFacts round, List<Overlay> overlays, List<Candidate> candidates,
                     int sourceCount, int debugCount, boolean caDirectory, boolean pair, boolean layoutPoint,
                     boolean shapeConfirmed, boolean etcDeclared, boolean overlayConfirmed) {
        this.profile = profile;
        this.round = round;
        this.overlays = AcceptedFacts.immutable(overlays);
        this.candidates = AcceptedFacts.immutable(candidates);
        this.sourceCount = sourceCount;
        this.debugCount = debugCount;
        this.caDirectory = caDirectory;
        this.pair = pair;
        this.layoutPoint = layoutPoint;
        this.shapeConfirmed = shapeConfirmed;
        this.etcDeclared = etcDeclared;
        this.overlayConfirmed = overlayConfirmed;
    }
}
