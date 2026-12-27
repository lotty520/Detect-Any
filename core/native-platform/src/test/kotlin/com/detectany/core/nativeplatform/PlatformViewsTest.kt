package com.detectany.core.nativeplatform

import com.detectany.core.nativeplatform.views.HardwareViews
import com.detectany.core.nativeplatform.views.ProfileView
import kotlin.test.*

class PlatformViewsTest {
    @Test fun rhythmStopsAtTheFirstCompleteWindow() {
        val window = HardwareViews.Window()
        val input = floatArrayOf(1f, 2f, 3f)
        repeat(15) { window.record(it * 8L, input) }
        assertNull(window.result(120))
        window.record(120, input)
        input[1] = 5f
        window.record(128, input)
        val result = assertNotNull(window.result(128))
        assertTrue(result.constant)
        assertEquals(16, result.count)
        assertEquals(2f, result.first[1])
    }

    @Test fun shortAndChangingSamplesAreDistinct() {
        val window = HardwareViews.Window()
        window.record(0L, floatArrayOf(1f))
        repeat(24) { window.record(it.toLong(), floatArrayOf(1f, it.toFloat(), 0f)) }
        assertNull(window.result(99))
        assertFalse(assertNotNull(window.result(100)).constant)
    }

    @Test fun userConflictAndMissingSignalsStayUnknown() {
        assertEquals(ProfileView.Basis.UNKNOWN, ProfileView.classify().basis)
        val conflict = ProfileView.classify(system = true, managed = true)
        assertEquals(ProfileView.Type.UNKNOWN, conflict.type)
        assertEquals(ProfileView.Basis.CONFLICT, conflict.basis)
        assertEquals(ProfileView.Type.WORK, ProfileView.classify(managed = true).type)
    }
}
