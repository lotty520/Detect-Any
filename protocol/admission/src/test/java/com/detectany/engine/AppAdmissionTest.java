package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.apptrial.*;
import java.util.*;
import org.junit.Test;
import static com.detectany.engine.AppFacts.*;
import static org.junit.Assert.*;

public class AppAdmissionTest {
    private static Target target(int slot, Mode mode) {
        return new Target("app." + slot, "HOOK", "fixture", Grade.B, mode);
    }
    private static final Profile EMPTY = new Profile(Collections.emptyList());
    private static final Profile PIN = new Profile(Collections.singletonList(target(1, Mode.PIN)));

    private static AppSample.Builder sample(AppState state) {
        return AppSample.newBuilder().setVersion(1).setState(state);
    }

    private static void reject(AppSample.Builder builder, Profile profile) {
        assertThrows(Contract.Rejection.class, () -> AppAdmission.validate(builder.build().toByteArray(), profile));
    }

    @Test public void bindStatusAndTargetCount() {
        AppSample.Builder empty = sample(AppState.UNCONFIGURED);
        AppSample.Builder failed = sample(AppState.FAILED);
        assertEquals(State.UNCONFIGURED, AppAdmission.validate(empty.build().toByteArray(), EMPTY).state);
        assertEquals(State.FAILED, AppAdmission.validate(failed.build().toByteArray(), PIN).state);
        reject(failed, EMPTY);
        reject(empty, PIN);
        reject(sample(AppState.COMPLETE), PIN);
        reject(sample(AppState.COMPLETE).addRelations(AppRelation.PIN_EQUAL), EMPTY);
        reject(sample(AppState.COMPLETE).addRelations(AppRelation.PIN_EQUAL).addRelations(AppRelation.PIN_EQUAL), PIN);
        reject(failed.addRelations(AppRelation.NOT_OBSERVED), PIN);
        reject(empty.addRelations(AppRelation.VISIBLE), EMPTY);
    }

    @Test public void bindRelationToEveryMode() {
        for (Mode mode : Mode.values()) {
            Profile one = new Profile(Collections.singletonList(target(1, mode)));
            for (Relation r : Relation.values()) {
                AppSample.Builder b = sample(AppState.COMPLETE).addRelations(AppRelation.valueOf(r.name()));
                if (r == Relation.NOT_OBSERVED || r.mode == mode) {
                    assertEquals(r, AppAdmission.validate(b.build().toByteArray(), one).relations.get(0));
                } else reject(b, one);
            }
        }
    }

    @Test public void rejectInvalidFrames() {
        reject(sample(AppState.UNCONFIGURED).clearVersion(), EMPTY);
        reject(sample(AppState.UNCONFIGURED).setVersion(2), EMPTY);
        reject(sample(AppState.UNCONFIGURED).setStateValue(4), EMPTY);
        reject(sample(AppState.COMPLETE).addRelationsValue(0), PIN);
        reject(sample(AppState.COMPLETE).addRelationsValue(8), PIN);
        for (byte[] bytes : new byte[][] {null, {}, new byte[145], {8,1,16,1,16,1},
            {8,1,16,1,32,1}, {8,1,16,1,(byte) 0xc0,62,0}, {8,1,16,1,26,3,1}}) {
            assertThrows(Contract.Rejection.class, () -> AppAdmission.validate(bytes, EMPTY));
        }
    }

    @Test public void capacityAndImmutableProfile() {
        List<Target> targets = new ArrayList<>();
        AppSample.Builder b = sample(AppState.COMPLETE);
        for (int i = 0; i < 64; i++) {
            targets.add(target(i, Mode.NAME));
            b.addRelations(AppRelation.VISIBLE);
        }
        Profile full = new Profile(targets);
        targets.add(target(64, Mode.NAME));
        assertEquals(64, AppAdmission.validate(b.build().toByteArray(), full).relations.size());
        reject(b.addRelations(AppRelation.VISIBLE), full);
        assertThrows(IllegalArgumentException.class, () -> new Profile(targets));
        assertThrows(IllegalArgumentException.class, () -> new Profile(Collections.nCopies(2, targets.get(0))));
    }
}
