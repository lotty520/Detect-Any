package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.endpointtrial.*;
import com.detectany.engine.EndpointFacts.Profile;
import com.detectany.engine.EndpointFacts.Target;
import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class EndpointAdmissionTest {
    private static final Target FILE = new Target("file", "C", "HOOK", null, true);
    private static final Profile ALLOWED = new Profile(Collections.singletonList(FILE), true);
    private static final Profile BLOCKED = new Profile(Collections.singletonList(FILE), false);

    private static EndpointSample.Builder sample() {
        return EndpointSample.newBuilder().setVersion(1).setProfile(26).setTable(UnixTable.READ)
            .addRelations(UnixRelation.NONE).addFiles(FileState.INACCESSIBLE);
    }

    private static void reject(EndpointSample.Builder b) {
        assertThrows(Contract.Rejection.class, () -> EndpointAdmission.validate(b.build().toByteArray(), ALLOWED));
    }

    @Test public void bindGateAndExactCardinalities() {
        byte[] complete = sample().build().toByteArray();
        assertEquals(EndpointFacts.FileState.INACCESSIBLE, EndpointAdmission.validate(complete, ALLOWED).files.get(0));
        assertThrows(Contract.Rejection.class, () -> EndpointAdmission.validate(complete, BLOCKED));
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validate(complete));
        reject(sample().clearFiles());
        reject(sample().addFiles(FileState.ABSENT));
        reject(sample().clearRelations());
        reject(sample().addRelations(UnixRelation.EXACT));
        reject(sample().setTable(UnixTable.READ_FAILED));
        reject(sample().setTable(UnixTable.RESTRICTED));
        EndpointSample.Builder blocked = sample().setTable(UnixTable.RESTRICTED).clearRelations();
        reject(blocked);
        assertTrue(EndpointAdmission.validate(blocked.build().toByteArray(), BLOCKED).relations.isEmpty());
        assertEquals(EndpointFacts.Table.READ_FAILED, EndpointAdmission.validate(
            blocked.setTable(UnixTable.READ_FAILED).build().toByteArray(), ALLOWED).table);
    }

    @Test public void rejectMalformedOrUnexpectedData() {
        reject(sample().setVersion(2));
        reject(sample().clearVersion());
        reject(sample().setProfile(25));
        reject(sample().clearProfile());
        reject(sample().setTableValue(0));
        reject(sample().setRelationsValue(0, 5));
        reject(sample().setFilesValue(0, 0));
        for (byte[] bytes : new byte[][] {null, {}, new byte[145],
            {8,1,16,26,24,3,32,1,40,3,8,1}, {8,1,16,26,24,3,32,1,40,3,48,1},
            {8,1,16,26,24,3,32,1,40,3,(byte) 0xc0,62,1}, {8,1,16,26,24,3,34,2,1}}) {
            assertThrows(Contract.Rejection.class, () -> EndpointAdmission.validate(bytes, ALLOWED));
        }
    }

    @Test public void largestProfileAndOverflow() {
        List<Target> targets = new ArrayList<>();
        EndpointSample.Builder b = sample().clearRelations().clearFiles();
        for (int i = 0; i < 32; i++) {
            targets.add(new Target("file" + i, "C", "HOOK", null, true));
            b.addRelations(UnixRelation.SUFFIX).addFiles(FileState.ABSENT);
        }
        Profile profile = new Profile(targets, true);
        targets.add(FILE);
        assertEquals(32, EndpointAdmission.validate(b.build().toByteArray(), profile).files.size());
        assertThrows(IllegalArgumentException.class, () -> new Profile(targets, true));
        assertThrows(IllegalArgumentException.class, () -> new Profile(Arrays.asList(FILE, FILE), false));
        assertThrows(Contract.Rejection.class, () -> EndpointAdmission.validate(
            b.addRelations(UnixRelation.EXACT).build().toByteArray(), profile));
    }
}
