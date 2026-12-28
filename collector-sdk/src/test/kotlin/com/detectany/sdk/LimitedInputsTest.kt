package com.detectany.sdk

import com.detectany.protocol.Wire
import com.detectany.protocol.runtimetrial.*
import com.detectany.sdk.internal.BehaviorReader
import com.detectany.sdk.internal.InstrumentReader
import com.detectany.sdk.internal.procBytes
import com.detectany.sdk.internal.procLines
import java.io.File
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class LimitedInputsTest {
    @Test fun procSnapshotsPreserveChunkBoundariesAndInterruptions() {
        val f = File.createTempFile("snapshot", ".txt")
        try {
            for (length in listOf(0, 1, 16383, 16384, 16385, 32768, 100001)) {
                val expected = ByteArray(length) { (it * 17).toByte() }
                f.writeBytes(expected)
                assertArrayEquals(expected, f.procBytes(length))
                if (length > 0) assertThrows(IllegalStateException::class.java) { f.procBytes(length - 1) }
            }
            f.writeText("a\nb\n")
            assertEquals(listOf("a","b"), f.procLines(4, 2))
            assertThrows(IllegalStateException::class.java) { f.procLines(4, 1) }
            Thread.currentThread().interrupt()
            assertThrows(InterruptedException::class.java) { f.procBytes(4) }
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
            f.delete()
        }
    }

    @Test fun masksKeepCaseSemanticsAndUseOneSnapshotPerRound() {
        val table = com.detectany.fixtures.publicInstrumentTable()
        val rows = table.mappings.flatMap { listOf(it.lowercase(), it.uppercase(), "é" + it.uppercase()) }
        val masks = rows.map { row ->
            table.mappings.indices.fold(0) { bits, i ->
                if (row.contains(table.mappings[i], ignoreCase = true)) bits or (1 shl i) else bits
            }
        }
        var calls = 0
        val reader = InstrumentReader(table, mappings = { calls++; rows }, threads = { emptyList() })
        repeat(2) { assertEquals(masks, Wire.instrumentTrial(reader.read().data).masksList) }
        assertEquals(2, calls)
    }

    @Test fun failedEnumerationIsNotAnEmptySuccessfulDirectory() {
        val keys = mapOf("test" to "value")
        assertThrows(AndroidFullReaders.MissingPropertyList::class.java) {
            AndroidFullReaders.propertyAreas(emptyMap()) { error("read") }
        }
        assertThrows(AndroidFullReaders.MissingPropertyAreas::class.java) { AndroidFullReaders.propertyAreas(keys) { null } }
        assertThrows(SecurityException::class.java) {
            AndroidFullReaders.propertyAreas(keys) { throw SecurityException() }
        }
        assertTrue(AndroidFullReaders.propertyAreas(keys) { emptyArray() }.isEmpty())
    }

    @Test fun invalidControlLeavesAllLabelSlotsUnknown() {
        val targets = listOf("first","second","third")
        val rejected = BehaviorReader.labels("control", targets) {
            assertEquals("control",it)
            longArrayOf(0,1)
        }
        assertEquals(List(3) { Label.LABEL_UNAVAILABLE }, rejected)
        val valid = BehaviorReader.labels("control", targets) {
            if (it == "second") longArrayOf(0,1) else longArrayOf(0,22)
        }
        assertEquals(listOf(Label.LABEL_OTHER,Label.LABEL_DENIED,Label.LABEL_OTHER), valid)
    }

    @Test fun localEndpointFailureDoesNotEraseIndependentObservations() {
        val targets = com.detectany.fixtures.publicInstrumentTable()
        fun sample(reader: InstrumentTargets.EndpointReader?, allowed: () -> Boolean) =
            Wire.instrumentTrial(InstrumentReader(targets, reader, allowed,
                mappings = { listOf("0000-1000 r--p 00000000 00:00 0") },
                threads = { listOf(targets.threads.first()) }).read().data)

        val disabled = sample(null) { error("permission check") }
        assertEquals(Quality.QUALITY_UNAVAILABLE,disabled.qualityList.last())
        assertEquals(1,disabled.threads)
        assertEquals(disabled, sample({ error("denied") }) { false })
        assertEquals(disabled, sample({ error("inaccessible") }) { throw SecurityException() })
        assertEquals(disabled, sample({ throw IOException() }) { true })
        val negative = sample({ InstrumentTargets.Endpoint(Quality.QUALITY_OK,Transport.TRANSPORT_NONE) }) { true }
        assertEquals(Quality.QUALITY_OK,negative.qualityList.last())
        assertEquals(Transport.TRANSPORT_NONE,negative.transport)
        val observed = sample({ InstrumentTargets.Endpoint(Quality.QUALITY_OK,Transport.TRANSPORT_DIRECT) }) { true }
        assertEquals(Transport.TRANSPORT_DIRECT, observed.transport)
        assertEquals(1,observed.threads)
    }
}
