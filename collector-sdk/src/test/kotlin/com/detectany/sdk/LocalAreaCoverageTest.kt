package com.detectany.sdk

import com.detectany.protocol.*
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.platformtrial.FullProperties
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class LocalAreaCoverageTest {
    private val keys = List(5) { AndroidFullReaders.Predicate("key$it", null) }
    private val values = mapOf("key1" to "present")
    private fun source(list: () -> Array<File>?) = FullCollectorSdk.PropertyReader { coverage ->
        AndroidFullReaders.properties(keys, listOf("key"), coverage, values, list) { "green" }
    }
    private fun collect(reader: FullCollectorSdk.Reader) =
        FullCollectorSdk(2601, mapOf(Slot.PROPERTIES to reader)).use { sdk ->
            sdk.collectLocalWithAreaCoverage()
        }

    @Test fun partialIsLocalOnlyAndEveryCallRechecksTheDirectory() {
        var calls = 0
        val reader = source { if (++calls == 1) null else emptyArray() }
        FullCollectorSdk(2601, mapOf(Slot.PROPERTIES to reader)).use { sdk ->
            val first = sdk.collectLocalWithAreaCoverage()
            assertEquals(13, first.planned)
            assertEquals(1, first.payloads)
            val raw = first.envelope!!.toByteArray()
            val decoded = CollectionDecoder.localFull(raw)
            val p = decoded.samples.getValue(3) as FullProperties
            assertFalse(p.areasAvailable)
            assertTrue(p.predicatesList[1])
            assertEquals(6, p.pairsCount)
            assertEquals(1, p.boot)
            val envelope = decoded.envelope
            val block = envelope.getBlocks(2)
            assertEquals(ExecutionStatus.PARTIAL, block.status)
            assertEquals(12, block.coverage.resolved)
            assertEquals(13, block.coverage.planned)
            assertThrows(Contract.Rejection::class.java) { CollectionDecoder.decode(raw, 2601) }
            assertThrows(Contract.Rejection::class.java) { CollectionDecoder.onlineFull(raw) }
            for (bad in listOf(block.toBuilder().setSchemaVersion(1),
                block.toBuilder().setCoverage(block.coverage.toBuilder().setResolved(0)),
                block.toBuilder().setStatus(ExecutionStatus.OK).setReason(Reason.NONE)
                    .setCoverage(block.coverage.toBuilder().setResolved(13)))) {
                assertThrows(Contract.Rejection::class.java) {
                    CollectionDecoder.localFull(envelope.toBuilder().setBlocks(2, bad).build().toByteArray())
                }
            }
            val next = CollectionDecoder.localFull(sdk.collectLocalWithAreaCoverage().envelope!!.toByteArray())
            assertNotEquals(envelope.scanId, next.envelope.scanId)
            assertTrue((next.samples.getValue(3) as FullProperties).areasAvailable)
            assertEquals(ExecutionStatus.OK, next.envelope.getBlocks(2).status)
            val old = sdk.collectLocal().envelope!!.toByteArray()
            assertThrows(Contract.Rejection::class.java) { CollectionDecoder.localFull(old) }
            assertEquals(1, (CollectionDecoder.decode(old, 2601).samples.getValue(3) as FullProperties).version)
            assertEquals(3, calls)
        }
    }

    @Test fun malformedAreasAndMismatchedCountsRejectBeforeDelivery() {
        val valid = FullProperties.parseFrom(source { emptyArray() }.sample(true).data)
        for (bad in listOf(valid.toBuilder().clearAreasAvailable(), valid.toBuilder().setAreasAvailable(false).addAreas(1),
                valid.toBuilder().addAreas(4), valid.toBuilder().addAreas(5), valid.toBuilder().clearPairs(),
                valid.toBuilder().clearPredicates(), valid.toBuilder().setVersion(1).clearAreasAvailable())) {
            val result = collect { FullCollectorSdk.Snapshot(bad.build().toByteArray()) }
            assertEquals(FullCollectorSdk.Status.REJECTED, result.status)
            assertNull(result.envelope)
        }
        FullCollectorSdk(47, mapOf(Slot.PROPERTIES to source { error("must not read") })).use {
            assertThrows(IllegalArgumentException::class.java) { it.collectLocalWithAreaCoverage() }
        }
    }

    @Test fun failedListStaysFailedAndAreaDenialIsPartial() {
        val path = com.detectany.protocol.platformtrial.FullPaths.newBuilder().setVersion(1)
            .setStates(ByteString.copyFrom(byteArrayOf(2))).build()
        val readers = mapOf(Slot.PATHS to FullCollectorSdk.Reader { FullCollectorSdk.Snapshot(path.toByteArray()) },
            Slot.PROPERTIES to FullCollectorSdk.PropertyReader {
                AndroidFullReaders.properties(keys, emptyList(), it, emptyMap(), { error("list") }) { error("get") }
            })
        FullCollectorSdk(2601, readers).use {
            val decoded = CollectionDecoder.localFull(it.collectLocalWithAreaCoverage().envelope!!.toByteArray())
            assertEquals(ExecutionStatus.FAILED, decoded.envelope.getBlocks(2).status)
            assertFalse(decoded.samples.containsKey(3))
        }
        val denied = collect(source { throw SecurityException() })
        val block = CollectionDecoder.localFull(denied.envelope!!.toByteArray()).envelope.getBlocks(2)
        assertEquals(ExecutionStatus.PARTIAL, block.status)
    }
}
