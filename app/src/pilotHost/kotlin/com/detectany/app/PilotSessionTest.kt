package com.detectany.app

import com.detectany.sdk.internal.DeviceProjection
import com.detectany.sdk.internal.DeviceCollector
import com.detectany.sdk.internal.Sample
import com.detectany.sdk.internal.properties

import com.detectany.collector.BoundedRunner
import com.detectany.collector.EvaluationClient
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.Limits
import com.detectany.protocol.Wire
import com.detectany.protocol.v1.*
import com.detectany.session.MemorySession
import com.google.protobuf.ByteString
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

/** ES-FR-004. Real projection and Java host with synthetic readings and an in-memory transport. */
class PilotSessionTest {
    private val key = ByteString.copyFromUtf8("0123456789abcdef")
    private val owner = MemorySession.Principal("sample", "offline")
    private val opening = SessionRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(key)
        .setPlatform(AndroidQuickV1.PLATFORM).setScenarioId(1).build().toByteArray()

    @Test fun completeQuickExchangeRetriesTheOriginalBytes() {
        MemorySession(owner, { 10L }, MemorySession.Proof.NOT_NEEDED).use { host ->
            val issued = host.open(owner, opening)
            val grant = Wire.grant(issued.toByteArray(), false, Limits.PILOT, key, issued.grant).grant
            val device = DeviceProjection(grant)
            val paths = device.paths((1..4).map { id ->
                PathRow.newBuilder().setObservationId(id).setTargetId(id)
                    .setDirect(Reading.ABSENT).setLibc(Reading.ABSENT).setJava(Reading.ABSENT)
                    .setNativeDelta(Delta.MATCH).setJavaDelta(Delta.MATCH)
                    .setExistenceConfirmation(Reading.NOT_READ).build()
            })
            val marker = "private-fixture-do-not-emit"
            val first = List(17) { Sample.of(if (it == 0) "green" else marker) }
            val blocks = device.properties(first, emptyMap(), Sample.of("green"), "condition")
            val original = device.encodeRequest(key, blocks.reversed() + paths)
            assertFalse(original.toString(Charsets.ISO_8859_1).contains(marker))

            val calls = AtomicInteger()
            val replies = LinkedBlockingQueue<EvaluationResponse>()
            EvaluationClient().use { client ->
                client.start(key, grant, original, 5000, { bytes, _ ->
                    assertArrayEquals(original, bytes)
                    val response = host.submit(owner, key, bytes)
                    if (calls.incrementAndGet() == 1) throw IOException("lost reply")
                    response.toByteArray()
                }, replies::add)
                val result = checkNotNull(replies.poll(6, TimeUnit.SECONDS))
                assertEquals(2, calls.get())
                assertEquals(EvaluationStatus.EVALUATED, result.status)
                assertEquals(4, result.coverage.requiredOk)
                assertEquals(CoverageState.COMPLETE, result.coverage.state)
                assertTrue(result.risk.conclusive)
                assertTrue(103 in result.risk.riskCodesList)
                assertFalse(result.toByteString().toStringUtf8().contains(marker))
                assertEquals(result, host.submit(owner, key, original))
            }
        }
    }

    @Test fun unknownBindingsAreRejectedBeforeNativeAccess() {
        MemorySession(owner, { 10L }, MemorySession.Proof.NOT_NEEDED).use { host ->
            val grant = host.open(owner, opening).grant
            val path = grant.getItems(0)
            BoundedRunner().use { pool ->
                for (invalid in listOf(
                    grant.toBuilder().setPlan(grant.plan.toBuilder().setRegistryVersion(2)),
                    grant.toBuilder().setItems(0, path.toBuilder().setCollectorId(14)),
                    grant.toBuilder().setItems(0, path.toBuilder().setSourceRole(2)),
                    grant.toBuilder().setItems(0, path.toBuilder().setSchemaId(2)),
                    grant.toBuilder().setItems(0, path.toBuilder().setItemId(grant.getItems(1).itemId)),
                    grant.toBuilder().addItems(path),
                )) {
                    assertThrows(IllegalArgumentException::class.java) {
                        DeviceCollector(invalid.build(), List(4) { "file-$it" }, List(17) { "key-$it" },
                            "condition", pool)
                    }
                }
            }
        }
    }
}
