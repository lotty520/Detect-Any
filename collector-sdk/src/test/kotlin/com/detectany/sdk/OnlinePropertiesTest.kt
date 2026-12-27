package com.detectany.sdk

import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.FullAvailability
import com.detectany.protocol.Wire
import com.detectany.protocol.platformtrial.FullProperties
import com.detectany.protocol.v1.ExecutionStatus
import java.io.File
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class OnlinePropertiesTest {
    private val values = mapOf("key0" to "present", "ro.debuggable" to "1", "ro.build.tags" to "test-keys")
    private fun read(online: Boolean = true, input: Map<String, String> = values,
                     list: () -> Array<File>?): FullProperties {
        val snapshot = AndroidFullReaders.properties(
            List(5) { AndroidFullReaders.Predicate("key$it", null) }, listOf("key0"), online, input, list,
        ) { key -> if (key == "ro.boot.verifiedbootstate") "green" else "same" }
        if (online) AndroidOnlineV2.validateSample(Slot.PROPERTIES, snapshot.data)
        else Wire.fullProperties(snapshot.data)
        return FullProperties.parseFrom(snapshot.data)
    }

    private fun entry(deny: Boolean = false) = object : File("local") {
        override fun canRead(): Boolean = if (deny) throw SecurityException() else true
        override fun length(): Long = 0
    }

    @Test fun failuresDoNotDropIndependentFactsOrKeepPartialAreaRows() {
        val available = read { emptyArray() }
        assertTrue(available.hasAreasAvailable() && available.areasAvailable)
        assertEquals(13,FullAvailability.of(available).resolved)
        val missing = available.toBuilder().setAreasAvailable(false).build()
        assertTrue(missing.debug && missing.testKeys && missing.residue)
        assertEquals(listOf(true,false,false,false,false),missing.predicatesList)
        // The third pair compares the explicit test-keys value to the fallback reading.
        assertEquals(listOf(1, 1, 2, 1, 1, 1),missing.pairsList)
        assertEquals(1,missing.boot)
        assertEquals(12,FullAvailability.of(missing).resolved)
        assertEquals(ExecutionStatus.PARTIAL,FullAvailability.of(missing).status)
        assertEquals(missing,read { null })
        assertEquals(missing,read { throw SecurityException() })
        assertEquals(missing,read { throw IOException() })
        assertEquals(missing,read { arrayOf(entry(),entry(true)) })
        assertEquals(missing,read { Array(65) { entry() } })
        val max = read { Array(64) { entry() } }
        assertTrue(max.areasAvailable)
        assertEquals(64,max.areasCount)
    }

    @Test fun legacyListFailureAndCancellationKeepTheirSemantics() {
        assertThrows(AndroidFullReaders.MissingPropertyList::class.java) {
            read(input = emptyMap()) { error("must not enumerate") }
        }
        assertThrows(InterruptedException::class.java) { read { throw InterruptedException() } }
        assertThrows(IllegalStateException::class.java) { read { error("unexpected") } }
        assertThrows(IOException::class.java) { read(false) { null } }
        assertThrows(SecurityException::class.java) { read(false) { throw SecurityException() } }
        val legacy = read(false) { emptyArray() }
        assertEquals(1,legacy.version)
        assertFalse(legacy.hasAreasAvailable())
        assertEquals(12,FullAvailability.of(legacy).resolved)
    }
}
