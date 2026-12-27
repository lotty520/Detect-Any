package com.detectany.sdk

import com.detectany.core.nativeplatform.views.IntegrityViews as Views
import com.detectany.protocol.Wire
import com.detectany.protocol.runtimetrial.*
import com.detectany.sdk.internal.CodeReader
import org.junit.Assert.*
import org.junit.Test

class CodeReaderTest {
    @Test fun positionsSurviveAndReferenceBytesStayLocal() {
        fun encode(value: Int) = CodeReader.encode(sequenceOf(
            Views.Entry(1, value.toLong(), ByteArray(32), ByteArray(32)),
            Views.Entry(4, value.toLong(), ByteArray(32), ByteArray(32) { value.toByte() })),
            true, Views.Target.values().asSequence().map {
                Views.Import(it.ordinal + 1, it, value.toLong(), 3, "/private/$value")
            })
        assertArrayEquals(encode(1), encode(2))
        val sample = Wire.integrityTrial(encode(1))
        assertEquals(listOf(1, 2, 1, 1, 3), sample.entriesValueList)
        assertEquals((1..6).toList(), sample.slotsList.map { it.targetValue })
        assertEquals(CodeState.CODESTATE_UNLOCATED, Wire.integrityTrial(CodeReader.unlocated()).state)
    }

    @Test fun shortReadAndExcessSlotsCannotProducePartialSamples() {
        assertThrows(IllegalArgumentException::class.java) {
            CodeReader.encode(sequenceOf(Views.Entry(0, 0, ByteArray(31), ByteArray(31))), false, emptySequence())
        }
        fun encoded(n: Int) = CodeReader.encode(emptySequence(), true,
            generateSequence { Views.Import(6, Views.Target.UNAVAILABLE) }.take(n))
        assertEquals(64, Wire.integrityTrial(encoded(64)).slotsCount)
        assertThrows(IllegalArgumentException::class.java) { encoded(65) }
    }
}
