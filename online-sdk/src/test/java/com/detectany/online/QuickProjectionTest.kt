package com.detectany.online

import com.detectany.protocol.*
import com.detectany.protocol.v1.*
import com.detectany.sdk.internal.*
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test

class QuickProjectionTest {
    private val plan = QuickProjection(ByteString.copyFrom(ByteArray(16)), AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS)

    @Test fun partialDoesNotLeakValuesOrChangeToNegative() {
        val sentinel = "sensitive-synthetic-text"
        val first = MutableList(17) { Sample.of(sentinel) }
        first[1] = Sample.of(sentinel, Completeness.TRUNCATED)
        first[2] = Sample(null, Reading.READ_FAILED, Completeness.INAPPLICABLE)
        val props = plan.properties(first, emptyMap(), Sample.of(null), sentinel)
        val denied = plan.paths((1..4).map { id ->
            PathRow.newBuilder().setTargetId(id).setObservationId(id).setDirect(Reading.DENIED).build()
        })
        val frame = plan.envelope(listOf(denied) + props)
        val bytes = frame.toByteArray()
        assertFalse(bytes.toString(Charsets.ISO_8859_1).contains(sentinel))
        val decoded = CollectionDecoder.onlineQuick(bytes)
        assertEquals(ExecutionStatus.PERMISSION_DENIED, denied.status)
        assertFalse(denied.hasPayload())
        assertEquals(ExecutionStatus.PARTIAL, props.first().status)
        assertEquals(14, props.first().coverage.resolved)
        val keys = decoded.samples[12] as PropertyBatch
        assertEquals(Completeness.TRUNCATED, keys.getRows(0).completeness)
        assertFalse(keys.rowsList.any { it.observationId == 101 })
        assertEquals(Reading.READ_FAILED, keys.getRows(1).state)
        assertEquals(ExecutionStatus.PARTIAL,props.last().status)
        assertEquals(0,props.last().coverage.resolved)
    }

    @Test fun allUnavailableIsNeverASubmission() {
        val absent = Sample.of(null)
        val props = plan.properties(List(17) { absent }, (6..17).associateWith { absent }, absent, "unused")
        val failed = plan.paths((1..4).map {
            PathRow.newBuilder().setDirect(Reading.READ_FAILED).build()
        })
        assertTrue((listOf(failed) + props).all { !it.hasPayload() })
        assertThrows(Contract.Rejection::class.java) {
            CollectionDecoder.onlineQuick(plan.envelope(listOf(failed) + props).toByteArray())
        }
    }
}
