package com.detectany.app

import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import org.junit.Assert.assertEquals
import org.junit.Test

class RuntimeReviewUnitTest {
    @Test
    fun unavailableIsDistinctFromClear() {
        fun state(value: String) = bridgeState(
            CollectorResult(CollectorId.C8_BEHAVIOR, CollectorResult.Status.OK, meta = mapOf("nativebridgeError" to value)),
        )
        assertEquals("clear", state("0"))
        assertEquals("error", state("1"))
        assertEquals("unavailable", state("-1"))
        assertEquals("unknown", state("2"))
        assertEquals("unknown", bridgeState(null))
    }

    @Test
    fun loaderCountsUseIdentityAndFollowSharedParentsOnce() {
        class Loader(parent: ClassLoader?) : ClassLoader(parent) {
            override fun equals(other: Any?) = other is Loader
            override fun hashCode() = 0
        }
        val parent = Loader(null)
        val child = Loader(parent)
        assertEquals("loaders=3 other=3", loaderCounts(listOf(child, null, child, Loader(parent))))
    }
}
