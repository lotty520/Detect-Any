package com.detectany.app

import org.junit.Assert.*
import org.junit.Test

class C5BaselineTest {
    private val valid = "app.fixture:B,app.two:C,app.three:C"
    private val observed = valid.split(',').toSet() + "app.extra:C"

    @Test fun requireConfiguredUniqueApprovedRows() {
        for (raw in listOf(null, "", " ", "app.fixture:B", valid + ",", valid + ",app.extra:C",
            valid.replace("two", "fixture"), valid.replace("two:C", "fixture:B"),
            valid.replace(":B", ":X"), valid.replace("fixture", "fixture!"))) {
            val error = assertThrows(IllegalArgumentException::class.java) {
                C5Baseline.verify(raw, true, observed)
            }
            assertFalse(error.message.orEmpty().contains("app."))
        }
        assertThrows(IllegalArgumentException::class.java) { C5Baseline.verify(valid, false, observed) }
    }

    @Test fun hitsMustMatchIndividually() {
        C5Baseline.verify(valid, true, observed)
        for (actual in listOf(emptySet(), observed - "app.fixture:B",
            observed - "app.fixture:B" + "app.fixture:C")) {
            val error = assertThrows(IllegalStateException::class.java) { C5Baseline.verify(valid, true, actual) }
            assertFalse(error.message.orEmpty().contains("app."))
        }
    }
}
