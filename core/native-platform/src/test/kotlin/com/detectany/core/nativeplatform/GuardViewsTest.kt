package com.detectany.core.nativeplatform

import com.detectany.core.nativeplatform.views.GuardViews
import java.io.FileNotFoundException
import java.io.IOException
import kotlin.test.*

class GuardViewsTest {
    @Test fun opensOnlyOneFixedSizeRecord() {
        var decodes = 0
        fun read(size: Int) = GuardViews.readBaseline({ ByteArray(size).inputStream() }) { decodes++; it }
        assertNull(GuardViews.readBaseline({ throw FileNotFoundException() }) { error("unexpected") })
        for (size in listOf(0, 35, 37, 65536)) assertFailsWith<IOException> { read(size) }
        assertEquals(0, decodes)
        assertEquals(36, read(36)?.size)
        assertEquals(1, decodes)
        assertFailsWith<IOException> { GuardViews.readBaseline({ ByteArray(36).inputStream() }) { null } }
        assertFailsWith<IOException> { GuardViews.readBaseline({ ByteArray(36).inputStream() }) { ByteArray(35) } }
        assertFailsWith<SecurityException> { GuardViews.readBaseline({ throw SecurityException() }) { it } }
    }

    @Test fun missingOrCorruptStatusNeverMeansZero() {
        fun read(text: String) = GuardViews.parseStatus(text.toByteArray())
        assertEquals(0L, read("Name: host\nTracerPid:\t0\n"))
        assertEquals(17L, read("TracerPid: 17\nThreads: 3"))
        for (text in listOf("", "XTracerPid: 0", "TracerPid:", "TracerPid: -1", "TracerPid: +0",
            "TracerPid: 1x", "TracerPid: 0\nTracerPid: 1", "TracerPid: " + "9".repeat(30),
            "TracerPid: 0\n" + "z".repeat(65536))) {
            assertEquals(-1L, read(text))
        }
    }
}
