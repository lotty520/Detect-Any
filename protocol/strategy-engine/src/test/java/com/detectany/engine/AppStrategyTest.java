package com.detectany.engine;

import java.util.*;
import org.junit.Test;
import static com.detectany.engine.AppFacts.*;
import static com.detectany.engine.AppStrategy.*;
import static org.junit.Assert.*;

public class AppStrategyTest {
    @Test public void confirmedApplicationCannotChangeRisk() {
        Profile profile = new Profile(Collections.singletonList(target(1, Grade.A, Mode.PIN)));
        DecisionResult baseline = null;
        for (Relation relation : new Relation[]{Relation.NOT_OBSERVED, Relation.PIN_EQUAL}) {
            FullStrategy strategy = new FullStrategy(new byte[16], 26, 4);
            strategy.paths(new FullFacts.Paths(Collections.singletonList(
                new FullFacts.Target("path.ksu", "C", "ROOT_KERNEL", "ksu", FullFacts.Kind.MODULE)),
                Collections.singletonList(4)));
            Result apps = evaluate(new AppFacts(profile, State.COMPLETE, Collections.singletonList(relation)));
            assertEquals(relation == Relation.PIN_EQUAL ? 1 : 0, apps.listEvidence.size());
            strategy.apps(apps);
            DecisionResult result = strategy.finish();
            assertNotNull(result.score);
            if (baseline == null) baseline = result;
            else {
                assertEquals(baseline.score, result.score);
                assertEquals(baseline.conclusive, result.conclusive);
                assertEquals(baseline.rating, result.rating);
                assertEquals(baseline.riskCodes, result.riskCodes);
                assertEquals(baseline.evidence.size(), result.evidence.size());
            }
        }
    }

    private static Target target(int slot, Grade grade, Mode mode) {
        return new Target("app." + slot, "HOOK", "fixture", grade, mode);
    }

    @Test public void evidenceStrengthAndOrderForEveryGrade() {
        for (Grade grade : Grade.values()) {
            Profile profile = new Profile(Arrays.asList(target(1, grade, Mode.NAME), target(2, grade, Mode.PIN),
                target(3, grade, Mode.CONTENT), target(4, grade, Mode.CONTENT)));
            Result result = evaluate(new AppFacts(profile, State.COMPLETE, Arrays.asList(Relation.VISIBLE,
                Relation.PIN_EQUAL, Relation.CONTENT_PRESENT, Relation.CONTENT_UNCONFIRMED)));
            List<Match> rows = result.listEvidence;
            assertEquals(4, rows.size());
            Grade verified = grade == Grade.C ? Grade.C : Grade.B;
            assertEquals(Grade.C, rows.get(0).grade);
            assertEquals(verified, rows.get(1).grade);
            assertEquals(verified, rows.get(2).grade);
            assertEquals(Grade.C, rows.get(3).grade);
            assertEquals(EvidenceKind.CERTIFICATE, rows.get(1).evidence);
            assertEquals(EvidenceKind.CONTENT, rows.get(2).evidence);
            assertEquals(EvidenceKind.UNCONFIRMED_CONTENT, rows.get(3).evidence);
            for (int i = 0; i < rows.size(); i++) {
                assertEquals("app." + (i + 1), rows.get(i).id);
                assertEquals("HOOK", rows.get(i).category);
                assertEquals("fixture", rows.get(i).framework);
            }
            assertThrows(UnsupportedOperationException.class, rows::clear);
        }
    }

    @Test public void noFallbackForPinsOrInvisibleTargets() {
        Profile profile = new Profile(Arrays.asList(target(1, Grade.A, Mode.PIN),
            target(2, Grade.B, Mode.PIN), target(3, Grade.C, Mode.NAME)));
        Result result = evaluate(new AppFacts(profile, State.COMPLETE,
            Arrays.asList(Relation.PIN_UNAVAILABLE, Relation.PIN_DIFFERENT, Relation.NOT_OBSERVED)));
        assertTrue(result.listEvidence.isEmpty());
        assertEquals(State.COMPLETE, result.state);
        assertEquals(State.FAILED, evaluate(new AppFacts(profile, State.FAILED, Collections.emptyList())).state);
        assertEquals(State.UNCONFIGURED, evaluate(new AppFacts(new Profile(Collections.emptyList()),
            State.UNCONFIGURED, Collections.emptyList())).state);
    }
}
