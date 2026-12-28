package com.detectany.candidate;

import com.detectany.online.OnlineSdk;
import java.util.Collections;
import static org.junit.Assert.*;

final class SummaryContract {
    static final String VERSION = "RC3";

    static void check(OnlineSdk.Result result, String json) {
        assertEquals(2, result.outputVersion);
        assertTrue(json.contains("\"categories\""));
        assertEquals(result.tier == OnlineSdk.Tier.L1
            ? Collections.singletonList(OnlineSdk.RiskCategory.INSTRUMENTATION)
            : Collections.emptyList(), result.risk.categories);
    }
}
