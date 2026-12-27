package com.detectany.engine;

import com.detectany.protocol.Contract.Rejection;
import com.detectany.protocol.platformtrial.FullPaths;
import com.detectany.protocol.platformtrial.FullProperties;
import com.google.protobuf.ByteString;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.engine.FullFacts.*;

public class FullAdmissionTest {
    private final Target path = new Target("path.fixture", "C", "HOOK", null, Kind.PATH);

    private static byte[] paths(byte... states) {
        return FullPaths.newBuilder().setVersion(1).setStates(ByteString.copyFrom(states)).build().toByteArray();
    }

    @Test public void rejectInvisibleDifferencesAndWrongTargetCounts() {
        for (int x : new int[]{6, 7, 8, 9, 16, 17, 32, 255}) {
            assertThrows(Rejection.class, () -> FullAdmission.paths(paths((byte)x), Collections.singletonList(path)));
        }
        assertThrows(Rejection.class, () -> FullAdmission.paths(paths((byte)2), Collections.emptyList()));
        assertEquals(256, FullAdmission.paths(paths(new byte[256]), Collections.nCopies(256, path)).states.size());
        assertThrows(Rejection.class, () -> FullAdmission.paths(paths(new byte[257]), Collections.nCopies(257, path)));
    }

    @Test public void propertyGroupsAreDenseAndPairCoverageIsMandatory() {
        FullProperties.Builder b = FullProperties.newBuilder().setVersion(1).setBoot(0).setResidue(false)
            .setDebug(false).setTestKeys(false).addAllPairs(Collections.nCopies(6, 0));
        for (FullProperties.Builder invalid : Arrays.asList(b.clone().setResidue(true), b.clone().clearPairs(),
            b.clone().addAreas(5), b.clone().addAreas(4), b.clone().addPredicates(true),
            b.clone().addAllAreas(Collections.nCopies(65, 1)))) {
            assertThrows(Rejection.class, () -> FullAdmission.properties(invalid.build().toByteArray(), Collections.emptyList()));
        }
        assertEquals(3, FullAdmission.properties(b.addAreas(1).addAreas(5).addAreas(2).build().toByteArray(),
            Collections.emptyList()).areas.size());
    }
}
