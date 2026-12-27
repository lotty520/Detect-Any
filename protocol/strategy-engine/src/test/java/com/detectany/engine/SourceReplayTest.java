package com.detectany.engine;

import java.util.*;
import java.util.concurrent.*;
import static com.detectany.engine.AcceptedFacts.Coverage.COMPLETE;
import static org.junit.Assert.*;
import org.junit.Test;

/** Non-migrated sources are offline test vectors only. */
public class SourceReplayTest {
    @Test public void onlyTrustedCurrentRoundSourcesCanEarnBonuses() {
        Evidence primary = sample(9,"primary","C","HOOK",1);
        Evidence sameMapping = sample(9,"triple.svc_libc.shadow","A","HOOK",2);
        Evidence appList = sample(5,"prop.magisk_version","B","ROOT_USERSPACE",3);
        Set<Evidence> excluded = new HashSet<>(Arrays.asList(appList, sameMapping));
        DecisionResult result = Scoring.decide(new byte[16], COMPLETE, true,
            Arrays.asList(primary, sameMapping, appList), excluded);
        assertEquals(replay(primary).domains, result.domains);
        assertTrue(result.bonuses.isEmpty());
        assertFalse(result.conclusive);
        assertEquals(3, result.evidence.size());
    }
    private static Evidence sample(int source, String id, String grade, String category, long ref) {
        return new Evidence(source, id, grade, category, null, 999, Collections.singletonList(ref));
    }

    private static DecisionResult replay(Evidence... evidence) {
        return Scoring.decide(new byte[16], COMPLETE, true, Arrays.asList(evidence));
    }

    @Test public void mostSpecificPrefixAndStableTie() {
        Evidence f = sample(3, "abc", "B", "A", 1);
        Scoring.Rule shortRule = new Scoring.Rule("short", "A", 2, true, "a");
        Scoring.Rule general = new Scoring.Rule("general", "A", 3, false, "ab");
        Scoring.Rule named = new Scoring.Rule("named", "A", 4, true, "ab");
        Scoring.Rule last = new Scoring.Rule("last", "A", 5, true, "ab");
        assertSame(general, Scoring.best(f, Arrays.asList(shortRule, general)));
        assertSame(named, Scoring.best(f, Arrays.asList(shortRule, general, named, last)));
    }

    @Test public void independentOfImplementationAndOrder() throws Exception {
        Evidence a = sample(1,"triple.java_native.one","B","HOOK",1);
        Evidence copy = sample(1,a.id,"B","HOOK",2);
        Evidence sameId = sample(3,a.id,"B","OTHER",3);
        Evidence sameDomain = sample(3,"triple.java_native.two","B","HOOK",4);
        Evidence independent = sample(3,"two","B","OTHER",5);
        assertFalse(replay(a,sameId).conclusive);
        assertFalse(replay(a,sameDomain).conclusive);
        assertTrue(replay(a,independent).conclusive);
        assertEquals(replay(a).domains, replay(a,copy).domains);
        assertEquals(2,replay(a,copy).evidence.size());
        assertEquals(45,replay(a,copy,sameDomain).domains.get("HOOK").intValue());
        assertEquals(Collections.singletonMap("rule.hook",15),replay(a,copy,sameDomain).bonuses);
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<DecisionResult>> jobs = new ArrayList<>();
            for (int i=0; i<100; i++) {
                final boolean split = i%2 == 0;
                jobs.add(pool.submit(() -> split ? replay(a,copy,independent) : replay(a,independent)));
            }
            for (Future<DecisionResult> job : jobs) {
                DecisionResult result = job.get(5,TimeUnit.SECONDS);
                assertEquals(replay(a,independent).domains,result.domains);
                assertEquals(replay(a,independent).score,result.score);
                assertTrue(result.conclusive);
            }
        } finally { pool.shutdownNow(); }
    }

    @Test public void cloudRequiresDesignatedThree() {
        Evidence sim = sample(10,"sim.all_absent","C","A",1);
        Evidence sensor = sample(10,"emulator.sensors_absent","C","B",2);
        for (String id : Arrays.asList("battery.framework_only","battery.zero_temperature","battery.level_without_voltage")) {
            Evidence battery = sample(10,id,"C","C",3);
            assertTrue(replay(sim,battery,sensor).conclusive);
            assertFalse(replay(sim,battery).conclusive);
            assertFalse(replay(sensor,battery).conclusive);
            assertFalse(replay(sim,battery,sample(10,sensor.id,"B","B",4)).conclusive);
        }
    }
}
