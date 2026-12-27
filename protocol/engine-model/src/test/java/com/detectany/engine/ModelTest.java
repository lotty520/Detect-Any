package com.detectany.engine;

import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class ModelTest {
    @Test public void defensiveCopiesAndNoImplicitScore() {
        byte[] scan = new byte[16];
        List<AcceptedFacts.Item> source = new ArrayList<>();
        AcceptedFacts accepted = new AcceptedFacts(scan, 1, 1, 1, 1L, source, true);
        scan[0] = 1;
        accepted.scanId()[1] = 1;
        source.add(null);
        assertArrayEquals(new byte[16], accepted.scanId());
        assertFalse(accepted.hasEvidenceInput);
        assertTrue(accepted.items.isEmpty());
        assertThrows(UnsupportedOperationException.class, () -> accepted.items.clear());
        List<Integer> codes = new ArrayList<>();
        DecisionResult zero = new DecisionResult(0, false, AcceptedFacts.Coverage.COMPLETE, codes);
        codes.add(4);
        assertTrue(zero.riskCodes.isEmpty());
        assertThrows(IllegalArgumentException.class, () -> new DecisionResult(null, false, accepted.coverage, codes));
        assertThrows(IllegalArgumentException.class, () -> new DecisionResult(101, true, accepted.coverage, codes));
    }
}
