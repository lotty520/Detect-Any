package com.detectany.sdk

import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.Contract
import com.detectany.protocol.v1.*
import com.detectany.sdk.internal.DeviceProjection
import com.detectany.sdk.internal.Sample
import com.detectany.sdk.internal.properties
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test

class LocalQuickRoundTest {
    private val round = LocalRound(AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS)
    private val projection = DeviceProjection(round.grant)
    private val failed = projection.header(AndroidQuickV1.PATH).setStatus(ExecutionStatus.FAILED)
        .setReason(Reason.READ_FAILURE).setCoverage(ItemCoverage.newBuilder().setPlanned(4)
            .setProgress(Progress.UNKNOWN)).build()
    private val properties = projection.properties(List(17) { Sample.of("fixture") },
        emptyMap(), Sample.of("fixture"), "fixture")

    private fun request(blocks: List<ObservationBlock>) =
        ByteString.copyFrom(projection.encodeRequest(round.id, blocks))

    @Test fun checkedEnvelopeAndCountsMatchTheProducedBytes() {
        val bytes = request(listOf(failed) + properties)
        val result = round.finish(QuickCollectorSdk.Status.OK, bytes, 17)
        assertEquals(EvaluationRequest.parseFrom(bytes).envelope, result.envelope)
        assertEquals(4, result.planned)
        assertEquals(3, result.payloads)
        assertEquals(bytes.size(), result.requestBytes)
        assertEquals(17L, result.collectUs)
        val empty = round.finish(QuickCollectorSdk.Status.TIMEOUT, null, 19)
        assertEquals(QuickCollectorSdk.Status.TIMEOUT, empty.status)
        assertNull(empty.envelope)
        assertEquals(0, empty.payloads)
        assertEquals(0, empty.requestBytes)
    }

    @Test fun missingDuplicateOrIsolatedBlocksNeverBecomeSuccess() {
        for (blocks in listOf(properties, properties + failed + failed,
                properties + failed.toBuilder().clearReason().build())) {
            assertThrows(IllegalStateException::class.java) {
                round.finish(QuickCollectorSdk.Status.OK, request(blocks), 17)
            }
        }
        val other = LocalRound(AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS)
        val error = assertThrows(Contract.Rejection::class.java) {
            other.finish(QuickCollectorSdk.Status.OK, request(properties + failed), 17)
        }
        assertEquals(Contract.Error.BINDING, error.reason)
    }
}
