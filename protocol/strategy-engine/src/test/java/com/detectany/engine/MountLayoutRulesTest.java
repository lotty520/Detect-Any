package com.detectany.engine;

import java.util.*;
import java.util.stream.Collectors;
import org.junit.Test;
import static com.detectany.engine.MountLayoutFacts.*;
import static org.junit.Assert.*;

public class MountLayoutRulesTest {
    private final MountStrategy strategy = new MountStrategy("fs", "registered");
    private final Profile profile = new Profile(new MountRoundFacts.Profile(10,
        Collections.singletonList("dev"), Collections.singletonList("ca")), "provider", "legacy",
        Collections.singletonList(new Target("compiler", "HOOK")));

    private MountRoundFacts round(MountFacts.View view) {
        return new MountRoundFacts(profile.round, new MountFacts(view, view == MountFacts.View.COMPLETE ? 9 : null,
            view == MountFacts.View.UNAVAILABLE ? MountFacts.Registration.SKIPPED : MountFacts.Registration.PRESENT),
            Collections.singletonList(MountRoundFacts.Relation.DIFFERENT),
            Collections.singletonMap(1, MountRoundFacts.Relation.DIFFERENT),
            MountRoundFacts.Certificates.CA_COMPLETE, Collections.singletonList(1));
    }

    @Test public void orderedMatchesIncludeOnlyEligibleRootEvidence() {
        MountLayoutFacts f = new MountLayoutFacts(profile, round(MountFacts.View.COMPLETE), Arrays.asList(
            new Overlay(Source.OTHER, Layers.NONE, true), new Overlay(Source.OTHER, Layers.TRACE, true),
            new Overlay(Source.LEGACY, Layers.BACKING, false), new Overlay(Source.OTHER, Layers.WRITABLE, false),
            new Overlay(Source.REGISTERED, Layers.NONE, true)), Arrays.asList(
            new Candidate(1, false), new Candidate(0, false), new Candidate(1, true),
            new Candidate(0, true), new Candidate(0, true)), 1, 1, true, true, true, true, true, true);
        List<MountStrategy.Match> matches = strategy.evaluateLayout(f);
        assertEquals(Arrays.asList("mount.art_compiler.compiler", "mount.art_data_override", "mount.system_ca_tmpfs",
            "mount.overlay", "mount.overlay", "mount.overlay", "mount.overlay", "mount.source_magisk",
            "mount.debug_ramdisk", "mount.too_clean", "mount.stdev_deviation.dev", "mount.native_pair",
            "mount.fstype_cross.47", "fs", "system_ca.ca"),
            matches.stream().map(m -> m.id).collect(Collectors.toList()));
        List<Integer> roots = new ArrayList<>();
        for (int i = 0; i < matches.size(); i++) if (matches.get(i).rootEvidence) roots.add(i);
        assertEquals(Arrays.asList(0, 1, 5, 6, 11), roots);
        assertEquals(2, matches.get(3).overlaySlot);
        assertEquals("C", matches.get(3).grade);
        assertEquals("B", matches.get(4).grade);
        assertEquals("legacy", matches.get(4).framework);
        assertEquals("B", matches.get(5).grade);
        assertNull(matches.get(5).framework);
        assertEquals("provider", matches.get(6).framework);
    }

    @Test public void partialTableBlocksFallbackButMissingTableAllowsIndependentShape() {
        for (MountFacts.View view : Arrays.asList(MountFacts.View.COMPLETE, MountFacts.View.PARTIAL,
                MountFacts.View.UNAVAILABLE)) {
            boolean complete = view == MountFacts.View.COMPLETE;
            MountLayoutFacts f = new MountLayoutFacts(profile, round(view), Collections.emptyList(),
                Collections.emptyList(), 0, 0, false, false, false, true, false, complete);
            List<MountStrategy.Match> out = new ArrayList<>();
            MountLayoutRules.views(f, out);
            assertEquals(view != MountFacts.View.PARTIAL, out.stream().anyMatch(m -> m.id.equals("mount.devpts_shape")));
            assertEquals(complete, out.stream().anyMatch(m -> m.id.equals("mount.overlay_view")));
        }
    }
}
