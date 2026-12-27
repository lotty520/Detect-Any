package com.detectany.engine;

import java.util.*;
import static com.detectany.engine.TraceFormatter.*;
import static com.detectany.engine.TraceFormatter.Audience.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class TraceTest {
    @Test public void filteringRebuildsIndicesWithoutLeakingRules() {
        byte[] scan = new byte[16];
        Evidence one = new Evidence(1,"fixture.a","A","HOOK",null,201,Collections.singletonList(3L));
        Evidence two = new Evidence(1,"fixture.b","B","HOOK",null,201,Arrays.asList(4L,5L));
        DecisionResult d = new DecisionResult(50,true,AcceptedFacts.Coverage.LIMITED,Collections.singletonList(201),
            scan,Arrays.asList(one,two),Collections.singletonMap("HOOK",70),Collections.singletonMap("rule",15));
        TraceFormatter f = new TraceFormatter();
        Set<Long> subset = new HashSet<>(Arrays.asList(4L,5L));
        Set<Long> all = new HashSet<>(Arrays.asList(3L,4L,5L));
        assertThrows(SecurityException.class, () -> new Context(scan,DETAIL,AUDIT,1,Language.EN,all));
        assertThrows(SecurityException.class, () -> new Context(scan,AUDIT,AUDIT,2,Language.EN,all));
        assertThrows(SecurityException.class, () -> f.format(d,new Context(scan,AUDIT,AUDIT,1,Language.EN,subset)));
        for (Language lang : Language.values()) {
            View detail = f.format(d,new Context(scan,DETAIL,DETAIL,1,lang,subset));
            assertEquals(Arrays.asList(4L,5L),detail.references);
            assertEquals(Arrays.asList(0,1),detail.indices.get(201));
            assertTrue(detail.bonuses.isEmpty() && detail.rules.isEmpty());
            View business = f.format(d,new Context(scan,BUSINESS,BUSINESS,1,lang,all));
            assertTrue(business.references.isEmpty() && business.domains.isEmpty());
            View audit = f.format(d,new Context(scan,AUDIT,AUDIT,1,lang,all));
            assertEquals(d.bonuses,audit.bonuses);
            assertEquals(business.summary.risk.score,detail.summary.risk.score);
            assertEquals(detail.summary.risk.score,audit.summary.risk.score);
        }
        scan[0] = 1;
        assertThrows(SecurityException.class, () -> f.format(d,new Context(scan,AUDIT,AUDIT,1,Language.EN,all)));
    }
}
