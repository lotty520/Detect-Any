package com.detectany.engine;

import java.util.*;
import static com.detectany.engine.AcceptedFacts.Coverage.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class FormatterConsumerTest {
    @Test public void standaloneViews() {
        SummaryFormatter formatter = new SummaryFormatter();
        SummaryFormatter.Access view = SummaryFormatter.Access.BUSINESS_V1;
        DecisionResult zero = new DecisionResult(0, false, COMPLETE, Collections.emptyList());
        assertEquals(0, formatter.format(zero, view).risk.score);
        assertEquals(DecisionResult.Rating.LOW, formatter.format(zero, view).risk.rating);
        assertNull(formatter.format(new DecisionResult(null, null, INCOMPLETE, Collections.emptyList()), view).risk);
        for (int score : new int[]{0,39,40,69,70,100}) {
            DecisionResult d = new DecisionResult(score, score >= 50, LIMITED, Collections.singletonList(201));
            SummaryFormatter.Summary summary = formatter.format(d, view);
            assertEquals(score, summary.risk.score);
            assertEquals(LIMITED, summary.coverage);
            assertEquals(score < 40 ? null : score < 70 ? DecisionResult.Rating.MEDIUM :
                DecisionResult.Rating.HIGH, summary.risk.rating);
        }
        assertThrows(SecurityException.class, () -> formatter.format(zero, null));
        assertThrows(ClassNotFoundException.class, () -> Class.forName("com.detectany.engine.QuickStrategy"));
    }
}
