package com.detectany.engine;

import java.util.Arrays;
import java.util.Collections;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.engine.EndpointFacts.*;
import static com.detectany.engine.EndpointStrategy.*;

public class EndpointStrategyTest {
    private final Target a = new Target("file-a", "C", "HOOK", "fixture", true);
    private final Target b = new Target("other", "C", "ZYGISK", null, false);
    private final Target c = new Target("file-c", "C", "HOOK", null, true);

    @Test public void retainTableOrderThenIndependentFiles() {
        Profile profile = new Profile(Arrays.asList(a, b, c), true);
        Result result = evaluate(new EndpointFacts(profile, Table.READ,
            Arrays.asList(Relation.EXACT, Relation.SUFFIX, Relation.ABSTRACT),
            Arrays.asList(FileState.PRESENT, FileState.INACCESSIBLE)));
        assertEquals(Reason.NONE, result.reason);
        assertEquals(1, result.inaccessibleFiles);
        assertEquals(4, result.matches.size());
        assertSame(a, result.matches.get(0).target);
        assertSame(b, result.matches.get(1).target);
        assertSame(c, result.matches.get(2).target);
        assertEquals(Source.TABLE, result.matches.get(2).source);
        assertSame(a, result.matches.get(3).target);
        assertEquals(Source.FILE, result.matches.get(3).source);
        assertThrows(UnsupportedOperationException.class, () -> result.matches.clear());
    }

    @Test public void distinguishCoverageWithoutLosingPositiveFile() {
        for (Table state : Arrays.asList(Table.RESTRICTED, Table.READ_FAILED)) {
            Profile profile = new Profile(Arrays.asList(a, b, c), state != Table.RESTRICTED);
            Result result = evaluate(new EndpointFacts(profile, state, Collections.emptyList(),
                Arrays.asList(FileState.ABSENT, FileState.PRESENT)));
            assertEquals(state == Table.RESTRICTED ? Reason.PLATFORM_LIMIT : Reason.DEGRADED, result.reason);
            assertEquals(0, result.inaccessibleFiles);
            assertEquals(1, result.matches.size());
            assertSame(c, result.matches.get(0).target);
        }
    }

    @Test public void missingAndUnknownAreNotMatches() {
        Profile profile = new Profile(Arrays.asList(a, c), true);
        Result result = evaluate(new EndpointFacts(profile, Table.READ,
            Arrays.asList(Relation.NONE, Relation.NONE), Arrays.asList(FileState.INACCESSIBLE, FileState.ABSENT)));
        assertTrue(result.matches.isEmpty());
        assertEquals(1, result.inaccessibleFiles);
        assertEquals(Reason.NONE, result.reason);
    }
}
