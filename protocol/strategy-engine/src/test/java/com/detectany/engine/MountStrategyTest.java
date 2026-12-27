package com.detectany.engine;

import java.util.Arrays;
import java.util.Collections;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import org.junit.Test;
import static com.detectany.engine.MountFacts.*;
import static com.detectany.engine.MountStrategy.LOW_COUNT;
import static org.junit.Assert.*;

public class MountStrategyTest {
    private final MountStrategy strategy = new MountStrategy("fixture", "example");

    @Test public void replayChangesOnlyTheBaselineRule() {
        MountFacts facts = new MountFacts(View.COMPLETE, 260, Registration.PRESENT);
        assertEquals(Arrays.asList(LOW_COUNT, strategy.registered), strategy.evaluate(facts, 261));
        for (Integer minimum : Arrays.asList(260, 259, null)) {
            assertEquals(Collections.singletonList(strategy.registered), strategy.evaluate(facts, minimum));
        }
        assertThrows(IllegalArgumentException.class, () -> strategy.evaluate(facts, 0));
        assertThrows(IllegalArgumentException.class, () -> strategy.evaluate(facts, 65536));
    }

    @Test public void independentSourcesAndMissingCoverage() {
        for (View view : View.values()) {
            if (view == View.COMPLETE) continue;
            assertTrue(strategy.evaluate(new MountFacts(view, null, Registration.SKIPPED), 120).isEmpty());
            assertEquals(Collections.singletonList(strategy.registered),
                strategy.evaluate(new MountFacts(view, null, Registration.PRESENT), 120));
        }
        for (Registration registration : Registration.values()) {
            if (registration == Registration.PRESENT) continue;
            assertEquals(Collections.singletonList(LOW_COUNT),
                strategy.evaluate(new MountFacts(View.COMPLETE, 119, registration), 120));
        }
    }

    @Test public void extendedRoundKeepsOriginalOrderAndIndependentCaMatches() {
        ArrayList<String> paths = new ArrayList<>(Arrays.asList("first", "second", "third"));
        MountRoundFacts.Profile profile = new MountRoundFacts.Profile(3, paths, Arrays.asList("alpha", "omega"));
        paths.clear();
        LinkedHashMap<Integer, MountRoundFacts.Relation> parts = new LinkedHashMap<>();
        parts.put(4, MountRoundFacts.Relation.DIFFERENT);
        parts.put(2, MountRoundFacts.Relation.READ_UNAVAILABLE);
        parts.put(1, MountRoundFacts.Relation.DIFFERENT);
        MountRoundFacts facts = new MountRoundFacts(profile,
            new MountFacts(View.COMPLETE, 2, Registration.PRESENT),
            Arrays.asList(MountRoundFacts.Relation.SAME, MountRoundFacts.Relation.DIFFERENT,
                MountRoundFacts.Relation.READ_UNAVAILABLE), parts, MountRoundFacts.Certificates.CA_INCOMPLETE,
            Arrays.asList(1, 2));
        parts.clear();
        assertEquals(Arrays.asList("mount.too_clean", "mount.stdev_deviation.second",
            "mount.fstype_cross." + ("/vendor".hashCode() & 0xffffffffL), "mount.fstype_cross.47",
            "fixture", "system_ca.alpha", "system_ca.omega"),
            strategy.evaluateRound(facts).stream().map(m -> m.id).collect(java.util.stream.Collectors.toList()));
        assertThrows(IllegalArgumentException.class, () -> new MountRoundFacts.Profile(null,
            Collections.emptyList(), Arrays.asList("omega", "alpha")));
    }
}
