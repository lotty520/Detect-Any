package com.detectany.app

import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class RuntimeReviewTest {
    @Test
    fun instrumentedControl() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("runtimeReview") == "1")
        val inst = InstrumentationRegistry.getInstrumentation()
        val lines = mutableListOf<String>()
        RuntimeReview.sample(inst.targetContext.applicationContext as DetectAnyApp) { line ->
            assertTrue(Regex("[a-zA-Z0-9=_ /+-]+").matches(line))
            lines.add(line)
            inst.sendStatus(2, Bundle().apply { putString("runtimeReview", line) })
        }
        assertEquals(4, lines.size)
        assertTrue(lines[0].startsWith("before C6_MEMORY_MAP OK loaders="))
        assertTrue(lines[1].startsWith("L2 c7=OK ") && lines[1].contains(" c8=OK bridge="))
        assertTrue(lines[2].startsWith("after C6_MEMORY_MAP OK loaders="))
        assertTrue(lines[3].startsWith("after C7_CODE_INTEGRITY OK entries="))
    }
}
