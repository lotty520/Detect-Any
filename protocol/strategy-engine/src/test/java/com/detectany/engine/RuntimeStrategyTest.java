package com.detectany.engine;

import java.util.*;
import org.junit.Test;
import static com.detectany.engine.RuntimeFacts.*;
import static com.detectany.engine.RuntimeStrategy.*;
import static org.junit.Assert.*;

public class RuntimeStrategyTest {
    @Test public void codeKeepsImportMultiplicityAndDistinguishesUnknown() {
        Result result = integrity(new Integrity(CodeState.LOCATED,
            Arrays.asList(Entry.UNAVAILABLE, Entry.DIFFERENT, Entry.EQUAL, Entry.EQUAL, Entry.EQUAL), true,
            Arrays.asList(new Slot(1, Target.UNAVAILABLE), new Slot(2, Target.ANONYMOUS),
                new Slot(2, Target.DIFFERENT), new Slot(3, Target.NO_REFERENCE), new Slot(4, Target.UNRESOLVED))));
        assertEquals(3, result.matches.size());
        assertEquals("integrity.prologue", result.matches.get(0).id);
        assertEquals("integrity.got_anon", result.matches.get(1).id);
        assertEquals("integrity.got_hooked", result.matches.get(2).id);
        for (Match m : result.matches) {
            assertEquals(2, m.slot);
            assertEquals("A", m.grade);
        }
        assertEquals(Status.DEGRADED, integrity(new Integrity(CodeState.UNLOCATED,
            Collections.emptyList(), false, Collections.emptyList())).status);
    }

    @Test public void onlyCompleteExactEvidenceReceivesRootMarkers() {
        for (boolean complete : new boolean[] {false, true}) {
            Result r = behavior(new Behavior(false, Abi.ARM64, complete ? Channel.COMPLETE : Channel.INCOMPLETE,
                Arrays.asList(false, true), complete ? Reply.MATCH : Reply.MATCH_WITH_ERROR, Legacy.OTHER,
                Arrays.asList(Label.DENIED, Label.UNAVAILABLE, Label.DENIED), Bridge.STICKY,
                Arrays.asList(Comparison.SAME, Comparison.EXISTENCE, Comparison.UNAVAILABLE)));
            assertEquals(8, r.matches.size());
            for (int i = 0; i < r.matches.size(); i++) {
                assertEquals(complete && (i == 1 || i == 2), r.matches.get(i).rootEvidence);
            }
            assertEquals("C", r.matches.get(3).grade);
            assertEquals("HOOK", r.matches.get(5).category);
            assertEquals("ZYGISK", r.matches.get(6).category);
            assertEquals(2, r.matches.get(7).slot);
        }
    }

    private static Result process(List<Integer> masks, int external, int regions, int bytes, Transport transport) {
        return instrument(new Instrument(false, Collections.nCopies(6, Quality.OK), masks, 0, 0,
            regions, bytes, external, transport));
    }

    @Test public void primaryIsBasedOnAllRowsAndPreservesMappingOrder() {
        Result shared = process(Arrays.asList(18, 17), 6, 0, 0, Transport.NONE);
        assertEquals(4, shared.matches.size());
        assertEquals(2, shared.matches.get(2).sameMappingAs);
        assertEquals(2, shared.matches.get(3).sameMappingAs);
        Result independent = process(Arrays.asList(18, 17, 16), 1, 0, 0, Transport.NONE);
        assertEquals(0, independent.matches.get(2).sameMappingAs);
        assertEquals(0, independent.matches.get(3).sameMappingAs);
    }

    @Test public void boundariesAndCoverage() {
        List<Integer> empty = Collections.emptyList();
        assertTrue(process(empty, 0, 1, 16383, Transport.NONE).matches.isEmpty());
        assertEquals(1, process(empty, 0, 1, 16384, Transport.NONE).matches.size());
        assertEquals(1, process(empty, 0, 2, 8192, Transport.NONE).matches.size());
        for (Transport type : Arrays.asList(Transport.DIRECT, Transport.UPGRADED)) {
            assertEquals("frida.dbus", process(empty, 0, 0, 0, type).matches.get(0).id);
        }
        assertEquals(Status.BLOCKED, instrument(new Instrument(false, Collections.nCopies(6, Quality.UNAVAILABLE),
            empty, 0, 0, 0, 0, 0, Transport.NONE)).status);
        Result reduced = instrument(new Instrument(false, Arrays.asList(Quality.OK, Quality.PARTIAL, Quality.OK,
            Quality.OK, Quality.OK, Quality.DEFAULT_ONLY), empty, 3, 3, 0, 0, 0, Transport.NONE));
        assertEquals(Status.DEGRADED, reduced.status);
        assertEquals(3, reduced.matches.size());
    }
}
