package com.detectany.sdk

import com.detectany.protocol.Wire
import com.detectany.protocol.platformtrial.Baseline.*
import com.detectany.protocol.platformtrial.Reading.*
import com.detectany.sdk.internal.GuardReader
import java.io.IOException
import java.nio.ByteBuffer
import org.junit.Assert.*
import org.junit.Test

class GuardReaderTest {
    private val reference = ByteBuffer.allocate(36).put(ByteArray(32) { 7 }).putInt(-2).array()

    private fun reader(
        baseline: () -> ByteArray? = { reference },
        signer: () -> ByteArray = { reference.copyOf(32) },
        dex: () -> Long = { 0xfffffffeL },
        trace: () -> Long = { 0L },
    ) = GuardReader(baseline, signer, dex, trace, ByteArray::contentEquals)

    @Test fun noBaselineNeverUsesTheCurrentHostAsReference() {
        var reads = 0
        fun read(asset: () -> ByteArray?) = Wire.guardTrial(reader(asset, { reads++; ByteArray(32) },
            { reads++; 0L }, { 5L }).read().data)
        val none = read { null }
        assertEquals(BASELINE_NOT_CONFIGURED, none.signature)
        assertEquals(none.signature, none.dex)
        for (invalid in listOf(read { ByteArray(35) }, read { ByteArray(37) },
            read { throw IOException() }, read { throw SecurityException() })) {
            assertEquals(BASELINE_UNAVAILABLE, invalid.signature)
            assertEquals(invalid.signature, invalid.dex)
            assertEquals(READING_YES, invalid.traced)
        }
        assertEquals(0, reads)
    }

    @Test fun unreadableFieldsAreIndependent() {
        val first = Wire.guardTrial(reader(signer = { throw SecurityException() }).read().data)
        assertEquals(BASELINE_UNAVAILABLE, first.signature)
        assertEquals(BASELINE_EQUAL, first.dex)
        assertEquals(READING_NO, first.traced)
        val second = Wire.guardTrial(reader(dex = { throw IOException() }, trace = { -1 }).read().data)
        assertEquals(BASELINE_EQUAL, second.signature)
        assertEquals(BASELINE_UNAVAILABLE, second.dex)
        assertEquals(READING_UNKNOWN, second.traced)
        val invalid = Wire.guardTrial(reader(signer = { ByteArray(0) }, dex = { 0x100000000L },
            trace = { throw SecurityException() }).read().data)
        assertEquals(BASELINE_UNAVAILABLE, invalid.signature)
        assertEquals(BASELINE_UNAVAILABLE, invalid.dex)
        assertEquals(READING_UNKNOWN, invalid.traced)
    }

    @Test fun freshObservationsContainOnlyThreeRelationships() {
        var round = 0
        val calls = IntArray(4)
        val source = reader({ calls[0]++; reference },
            { calls[1]++; if (round == 0) reference.copyOf(32) else ByteArray(32) { round.toByte() } },
            { calls[2]++; if (round == 0) 0xfffffffeL else round.toLong() },
            { calls[3]++; round.toLong() })
        assertEquals(0, calls.sum())
        val clean = Wire.guardTrial(source.read().data)
        assertEquals(BASELINE_EQUAL, clean.signature)
        assertEquals(BASELINE_EQUAL, clean.dex)
        assertEquals(READING_NO, clean.traced)
        round = 1
        val bytes = source.read().data
        assertEquals(8, bytes.size)
        val mismatch = Wire.guardTrial(bytes)
        assertEquals(BASELINE_DIFFERENT, mismatch.signature)
        assertEquals(BASELINE_DIFFERENT, mismatch.dex)
        assertEquals(READING_YES, mismatch.traced)
        round = 99
        assertArrayEquals(bytes, source.read().data)
        assertArrayEquals(intArrayOf(3, 3, 3, 3), calls)
        assertThrows(java.util.concurrent.CancellationException::class.java) {
            reader(dex = { throw java.util.concurrent.CancellationException() }).read()
        }
        assertThrows(InterruptedException::class.java) { reader(trace = { throw InterruptedException() }).read() }
    }
}
