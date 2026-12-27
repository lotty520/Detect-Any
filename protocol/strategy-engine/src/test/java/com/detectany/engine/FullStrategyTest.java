package com.detectany.engine;

import java.util.*;
import org.junit.Test;
import static com.detectany.engine.AcceptedFacts.Coverage.*;
import static com.detectany.engine.FullFacts.*;
import static com.detectany.engine.PlatformFacts.*;
import static org.junit.Assert.*;

public class FullStrategyTest {
    private static FullStrategy round() {
        return new FullStrategy(new byte[16], 26, 4);
    }

    @Test public void absentSourcesAndGuardCannotManufactureCleanCoverage() {
        assertThrows(IllegalArgumentException.class, () -> new FullStrategy(new byte[16], 27, 4));
        FullStrategy r = round();
        r.guard(new Guard(Baseline.EQUAL, Baseline.EQUAL, Reading.NO));
        DecisionResult empty = r.finish();
        assertNull(empty.score);
        assertEquals(INCOMPLETE, empty.coverage);
        assertThrows(IllegalStateException.class, r::finish);
        FullStrategy partial = round();
        partial.guard(new Guard(Baseline.DIFFERENT, Baseline.EQUAL, Reading.NO));
        DecisionResult hit = partial.finish();
        assertEquals(INCOMPLETE, hit.coverage);
        assertTrue(hit.conclusive);
        assertEquals(Collections.singletonList(205), hit.riskCodes);
    }

    @Test public void duplicateSubmissionClosesTheRound() {
        FullStrategy r = round();
        Guard g = new Guard(Baseline.EQUAL, Baseline.EQUAL, Reading.NO);
        r.guard(g);
        assertThrows(IllegalStateException.class, () -> r.guard(g));
        assertThrows(IllegalStateException.class, r::finish);
    }

    @Test public void pathKindsAndApplicationOnlyDifferencesAreFilteredBeforeScoring() {
        FullStrategy r = round();
        Target module = new Target("path.ksu", "C", "ROOT_KERNEL", "ksu", Kind.MODULE);
        Target app = new Target("path.hma.fixture", "A", "ANTI_DETECT_PRESENT", null, Kind.APP_PATH);
        Target executable = new Target("path.su.fixture", "C", "ROOT_USERSPACE", null, Kind.EXECUTABLE);
        r.paths(new Paths(Arrays.asList(module, app, executable, module), Arrays.asList(4, 29, 3, 3)));
        DecisionResult d = r.finish();
        assertEquals(1, d.evidence.size());
        assertEquals(Collections.singletonMap("rule.ksu", 14), d.bonuses);
        assertFalse(d.conclusive);
        assertNull(d.rating);
        assertEquals(Collections.singletonList(101), d.riskCodes);
    }

    @Test public void mappingCorroborationIsVisibleButCannotSupplyAnIndependentB() {
        FullStrategy r = round();
        r.instrument(new RuntimeFacts.Instrument(false, Collections.nCopies(6, RuntimeFacts.Quality.OK),
            Collections.singletonList(33), 0, 0, 0, 0, 2, RuntimeFacts.Transport.NONE));
        DecisionResult result = r.finish();
        assertEquals(3, result.evidence.size());
        assertEquals(Arrays.asList(203, 505), result.riskCodes);
        assertFalse(result.conclusive);
        assertEquals(2, result.domains.size());
        assertEquals(Integer.valueOf(15), result.domains.get("frida"));
        assertEquals(Integer.valueOf(16), result.domains.get("INSTRUMENTATION"));
    }

    @Test public void preserveOverlayWeightsAndChargeOnlyNamedCertificate() {
        List<Evidence> rows = Arrays.asList(
            new Evidence(2, "mount.system_ca_tmpfs", "C", "NETWORK_MITM", null, 603, Collections.singletonList(1L)),
            new Evidence(2, "system_ca.fixture", "C", "NETWORK_MITM", "fixture", 603, Collections.singletonList(2L)),
            new Evidence(2, "mount.overlay.1", "B", "ROOT_USERSPACE", "ksu", 104, Collections.singletonList(3L), true),
            new Evidence(8, "behavior.ksu_supercall", "B", "ROOT_KERNEL", "ksu", 101, Collections.singletonList(4L)));
        DecisionResult d = Scoring.full(new byte[16], COMPLETE, true, rows, Collections.emptySet());
        assertFalse(d.conclusive);
        assertEquals(Integer.valueOf(15), d.domains.get("OVERLAY_MOUNT"));
        assertEquals(Integer.valueOf(29), d.domains.get("ksu"));
        assertFalse(d.domains.containsKey("NETWORK_MITM"));
        assertEquals(Integer.valueOf(16), d.score);
        assertEquals(Arrays.asList(101, 104, 603), d.riskCodes);
    }

    @Test public void duplicatesAreTraceableAndBonusesApplyOnce() {
        FullStrategy r = round();
        r.properties(new FullFacts.Properties(Collections.emptyList(), Collections.emptyList(),
            Arrays.asList(0, 0, 1, 2, 0, 2), Arrays.asList(1, 2, 7), 1, true, false, false));
        DecisionResult d = r.finish();
        assertEquals(6, d.evidence.size());
        assertEquals(2, d.bonuses.size());
        assertEquals(Integer.valueOf(22), d.domains.get("pif"));
        assertEquals(Integer.valueOf(120), d.domains.get("ANTI_DETECT_PRESENT"));
        assertTrue(d.conclusive);
        assertEquals(Arrays.asList(103, 105, 106), d.riskCodes);
    }
}
