package com.detectany.engine;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;
import static com.detectany.engine.MemoryFacts.*;
import static com.detectany.engine.MemoryStrategy.*;
import static org.junit.Assert.*;

public class MemoryStrategyTest {
    private static final Source OWN = new Source(Role.ANCHOR, 1);
    private static final Source ENGINE = new Source(Role.ENGINE, 2);
    private static final Source BRIDGE = new Source(Role.BRIDGE, 2);

    private static Result review(Source... rows) {
        return evaluate(new MemoryFacts(Visibility.VISIBLE, 1, 0, false, rows.length, 0, 0, 0,
            Collections.emptyList(), true, 1, Arrays.asList(rows)));
    }

    @Test public void hostingRequiresAnchorUniqueOtherRootAndPair() {
        Result good = review(BRIDGE, ENGINE, OWN, ENGINE, OWN);
        assertEquals(1, good.matches.size());
        assertEquals("hosting.droidplugin", good.matches.get(0).id);
        assertEquals("C", good.matches.get(0).grade);
        assertTrue(review(ENGINE, BRIDGE).matches.isEmpty());
        assertTrue(review(OWN, ENGINE, BRIDGE, new Source(Role.ANCHOR, 0)).matches.isEmpty());
        assertTrue(review(OWN, ENGINE, BRIDGE, new Source(Role.ENGINE, 3)).matches.isEmpty());
        assertTrue(review(OWN, ENGINE, BRIDGE, new Source(Role.ENGINE, 0)).matches.isEmpty());
        assertTrue(review(OWN, ENGINE, new Source(Role.BRIDGE, 1)).matches.isEmpty());
        assertTrue(review(OWN, new Source(Role.ENGINE, 1), new Source(Role.BRIDGE, 1)).matches.isEmpty());
    }

    @Test public void preserveMultiplicityAndOnlyConfirmedInvisibility() {
        List<Label> labels = Arrays.asList(new Label(0, 2), new Label(1, 1), new Label(2, 0));
        for (Visibility v : Arrays.asList(Visibility.INVISIBLE, Visibility.UNAVAILABLE)) {
            Result result = evaluate(new MemoryFacts(v, 5, 0, true, 2, 1, 1, 2, labels, false, 0,
                Collections.emptyList()));
            List<Match> rows = result.matches;
            assertEquals("zygisknext", rows.get(0).framework);
            assertEquals("lsposed", rows.get(1).framework);
            assertEquals("lsposed", rows.get(2).framework);
            assertNull(rows.get(3).framework);
            assertEquals("mem.libart_cow", rows.get(4).id);
            assertEquals("mem.fd_data_adb", rows.get(5).id);
            assertEquals("mem.hidden_mapping", rows.get(6).id);
            assertEquals("mem.hidden_mapping", rows.get(7).id);
            assertEquals(v == Visibility.INVISIBLE ? 9 : 8, rows.size());
            assertEquals(v == Visibility.INVISIBLE ? Status.OK : Status.DEGRADED, result.status);
            if (v == Visibility.INVISIBLE) assertEquals("A", rows.get(8).grade);
        }
    }
}
