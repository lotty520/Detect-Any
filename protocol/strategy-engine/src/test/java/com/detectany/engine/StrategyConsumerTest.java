package com.detectany.engine;

import java.util.*;
import static com.detectany.engine.AcceptedFacts.*;
import static com.detectany.engine.QuickStrategy.Snapshot.*;
import static org.junit.Assert.*;
import org.junit.Test;

public class StrategyConsumerTest {
    @Test public void nativeDisagreementWithIdenticalAbsenceCounts() {
        for (int delta : new int[]{1,4}) {
            List<Fact> rows = new ArrayList<>();
            for (int i = 1; i <= 4; i++) {
                EnumMap<Field,Integer> values = new EnumMap<>(Field.class);
                values.put(Field.DIRECT, 2);
                values.put(Field.JAVA_DELTA, 1);
                values.put(Field.NATIVE_DELTA, i == 1 ? delta : 1);
                rows.add(new Fact(i, i, values, Collections.emptyList()));
            }
            Item item = new Item(11,1,1,true,Status.OK,Coverage.COMPLETE,1,3,
                new Counts(4,4,4,0,4,0,0),rows);
            AcceptedFacts input = new AcceptedFacts(new byte[16],1,1,1,10,Collections.singletonList(item),false);
            DecisionResult result = new QuickStrategy().evaluate(input, ANDROID_V26_RULES_4);
            assertEquals(delta == 1 ? 0 : 50, result.score.intValue());
            assertEquals(delta == 4, result.conclusive.booleanValue());
        }
        assertThrows(ClassNotFoundException.class, () -> Class.forName("com.detectany.engine.SummaryFormatter"));
    }
}
