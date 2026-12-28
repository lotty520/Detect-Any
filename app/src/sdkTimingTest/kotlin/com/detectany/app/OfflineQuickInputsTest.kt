package com.detectany.app

import com.detectany.data.signature.BundledSignatureDb
import com.detectany.sdk.QuickCollectorSdk
import org.junit.Assert.*
import org.junit.Test

class OfflineQuickInputsTest {
    @Test fun generatedInputsMatchTheOrderedValidatedResource() {
        val db = BundledSignatureDb.db
        assertEquals(26L, db.version)
        val targets = db.properties.filterNot { it.keyPrefix.startsWith("init.svc.") }
        val paths = db.paths.takeLast(4).map { it.path }
        val keys = targets.map { it.keyPrefix }
        val condition = targets.mapNotNull { it.valueContains }.single()
        assertEquals(paths, BuildConfig.L1_PATHS.split('\n'))
        assertEquals(keys, BuildConfig.L1_TARGETS.split('\n'))
        assertEquals(condition, BuildConfig.L1_CONDITION)
        createOfflineQuickSdk().close()
        assertThrows(IllegalArgumentException::class.java) {
            QuickCollectorSdk.v26(paths.reversed(), keys, condition).close()
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuickCollectorSdk.v26(paths, keys.reversed(), condition).close()
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuickCollectorSdk.v26(paths, keys, condition + "!").close()
        }
    }
}
