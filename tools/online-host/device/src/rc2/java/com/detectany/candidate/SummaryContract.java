package com.detectany.candidate;

import com.detectany.online.OnlineSdk;
import static org.junit.Assert.*;

/** Compatibility check against the actual historical API. */
final class SummaryContract {
    static final String VERSION = "RC2";

    static void check(OnlineSdk.Result result, String json) {
        assertEquals(1, result.outputVersion);
        assertFalse(json.contains("\"categories\""));
    }
}
