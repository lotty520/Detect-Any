package com.detectany.sdk

import com.detectany.protocol.AndroidFullV1
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.Wire
import com.detectany.sdk.internal.GuardReader
import com.detectany.protocol.platformtrial.FullPaths
import com.detectany.protocol.v1.*
import com.detectany.sdk.FullCollectorSdk.*
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger

class FullCollectorSdkTest {
    private val id = ByteString.copyFrom(ByteArray(16))
    private val grant = SessionGrant.newBuilder().setPlan(AndroidFullV1.plan(47)).setScanId(id)
        .setSessionId(id).setChallenge(ByteString.copyFrom(ByteArray(32)))
        .setIssuedAtMs(1).setDeadlineMs(5000).setExpiresAtMs(10001)
        .addAllItems(AndroidFullV1.ITEMS.reversed()).build()
    private fun frame(g: SessionGrant) = SessionResponse.newBuilder().setMajor(1).setMinor(0)
        .setRequestId(id).setStatus(SessionStatus.GRANTED).setGrant(g).build().toByteArray()
    private fun sample() = Snapshot(FullPaths.newBuilder().setVersion(1)
        .setStates(ByteString.copyFrom(byteArrayOf(2))).build().toByteArray())

    @Test fun localScanPreservesGapsAndExternalReplayProtection() {
        val sdk = FullCollectorSdk(47, mapOf(Slot.PATHS to Reader { sample() },
            Slot.APPS to Reader { throw SecurityException() }))
        sdk.use {
            val external = grant.toBuilder().setIssuedAtMs(80000).setExpiresAtMs(90000).build()
            assertEquals(Status.OK, sdk.collect(id, external, frame(external), 80000).status)
            val ids = mutableSetOf<ByteString>()
            repeat(2) {
                val local = sdk.collectLocal()
                assertEquals(Status.OK, local.status)
                val raw = checkNotNull(local.envelope)
                val envelope = CollectionEnvelope.parseFrom(raw)
                assertTrue(ids.add(envelope.scanId))
                assertEquals(AndroidFullV1.ITEMS.size, local.planned)
                assertEquals(1, local.payloads)
                assertEquals(local.planned, envelope.blocksCount)
                assertEquals(ExecutionStatus.PERMISSION_DENIED,
                    envelope.blocksList.single { it.itemId == Slot.APPS.item.itemId }.status)
                assertTrue(local.requestBytes > raw.size())
                assertTrue(local.collectUs >= 0)
            }
            assertEquals(Status.DUPLICATE, sdk.collect(id, external, frame(external), 80000).status)
        }
        val closed = sdk.collectLocal()
        assertEquals(Status.CLOSED, closed.status)
        assertNull(closed.envelope)
        assertEquals(0, closed.requestBytes)
    }

    @Test fun localFailureDoesNotReturnAnOldFrame() {
        var works = true
        FullCollectorSdk(47, mapOf(Slot.PATHS to Reader {
            if (works) sample() else throw SecurityException()
        })).use { sdk ->
            assertNotNull(sdk.collectLocal().envelope)
            works = false
            val failed = sdk.collectLocal()
            assertEquals(Status.UNAVAILABLE, failed.status)
            assertNull(failed.envelope)
            assertEquals(0, failed.payloads)
        }
    }

    @Test fun invalidAuthorizationCannotReadOrClaim() {
        val calls = AtomicInteger()
        val readers = mutableMapOf(Slot.PATHS to Reader { calls.incrementAndGet(); sample() })
        FullCollectorSdk(47, readers).use { sdk ->
            readers.clear()
            val wrong = grant.toBuilder().setPlan(AndroidFullV1.plan(48)).build()
            val changed = grant.toBuilder().setItems(0, grant.getItems(1)).build()
            val other = grant.toBuilder().setChallenge(ByteString.copyFrom(ByteArray(32) { 1 })).build()
            for (bad in listOf(wrong, changed)) {
                assertEquals(Status.REJECTED, sdk.collect(id, bad, frame(bad), 1).status)
            }
            for (bad in listOf(frame(other), byteArrayOf(1), ByteArray(18433))) {
                assertEquals(Status.REJECTED, sdk.collect(id, grant, bad, 1).status)
            }
            assertEquals(Status.REJECTED, sdk.collect(id, grant, frame(grant), 5001).status)
            assertEquals(0, calls.get())
            val ok = sdk.collect(id, grant, frame(grant), 1)
            assertEquals(Status.OK, ok.status)
            assertNotNull(ok.request)
            assertEquals(Status.DUPLICATE, sdk.collect(id, grant, frame(grant), 1).status)
            assertEquals(1, calls.get())
        }
    }

    @Test fun guardReferenceOpensOnlyAfterAuthorizationAndAtMostOnce() {
        val opens = AtomicInteger()
        val reader = GuardReader({ opens.incrementAndGet(); null },
            { error("no signer expected") }, { error("no dex expected") }, { -1L }, ByteArray::contentEquals)
        FullCollectorSdk(47, mapOf(Slot.GUARD to reader)).use { sdk ->
            assertEquals(Status.REJECTED, sdk.collect(id, grant, byteArrayOf(), 1).status)
            assertEquals(0, opens.get())
            val result = sdk.collect(id, grant, frame(grant), 1)
            val rows = Wire.fullBlocks(checkNotNull(result.request).toByteArray(), id, grant)
            assertEquals(ExecutionStatus.OK, rows.getValue(Slot.GUARD.item.itemId).status)
            assertEquals(grant.itemsCount - 1, rows.values.count { it.status == ExecutionStatus.NOT_CONFIGURED })
            assertEquals(Status.DUPLICATE, sdk.collect(id, grant, frame(grant), 1).status)
            assertEquals(1, opens.get())
        }
    }

    @Test fun independentFailuresPreserveDenominatorAndNoPayload() {
        FullCollectorSdk(47, mapOf(
            Slot.PATHS to Reader { sample() },
            Slot.APPS to Reader { throw SecurityException() },
            Slot.ENDPOINTS to Reader { throw UnsatisfiedLinkError() },
        )).use { sdk ->
            val result = sdk.collect(id, grant, frame(grant), 1)
            val blocks = Wire.fullBlocks(checkNotNull(result.request).toByteArray(), id, grant)
            assertEquals(grant.itemsCount, blocks.size)
            for (s in Slot.values()) {
                val row = blocks.getValue(s.item.itemId)
                assertEquals(s == Slot.PATHS, row.hasPayload())
                assertEquals(when (s) {
                    Slot.PATHS -> ExecutionStatus.OK
                    Slot.APPS -> ExecutionStatus.PERMISSION_DENIED
                    Slot.ENDPOINTS -> ExecutionStatus.FAILED
                    else -> ExecutionStatus.NOT_CONFIGURED
                }, row.status)
            }
        }
    }

    @Test fun malformedSnapshotAndUnavailableRoundNeverEscape() {
        assertThrows(IllegalArgumentException::class.java) { Snapshot(ByteArray(1025)) }
        assertThrows(IllegalArgumentException::class.java) { Snapshot(byteArrayOf(1), List(65) { 1 }) }
        for ((reader, expected) in listOf(
            Reader { Snapshot(byteArrayOf(8, 1)) } to Status.REJECTED,
            Reader { throw IllegalStateException() } to Status.UNAVAILABLE,
        )) {
            FullCollectorSdk(47, mapOf(Slot.PATHS to reader)).use { sdk ->
                val result = sdk.collect(id, grant, frame(grant), 1)
                assertEquals(expected, result.status)
                assertNull(result.request)
                assertEquals(Status.DUPLICATE, sdk.collect(id, grant, frame(grant), 1).status)
            }
        }
    }

    @Test fun duplicateWhileRunningAndClose() {
        val started = CountDownLatch(1)
        val done = CountDownLatch(1)
        val sdk = FullCollectorSdk(47, mapOf(Slot.PATHS to Reader {
            started.countDown()
            done.await()
            sample()
        }))
        val pool = Executors.newSingleThreadExecutor()
        try {
            val pending = pool.submit<Result> { sdk.collect(id, grant, frame(grant), 1) }
            assertTrue(started.await(3, TimeUnit.SECONDS))
            assertEquals(Status.DUPLICATE, sdk.collect(id, grant, frame(grant), 1).status)
            sdk.close()
            assertEquals(Status.CLOSED, pending.get(2, TimeUnit.SECONDS).status)
            assertEquals(Status.CLOSED, sdk.collect(id, grant, frame(grant), 1).status)
        } finally {
            done.countDown()
            sdk.close()
            pool.shutdownNow()
        }
    }

    @Test fun interruptedCallerAndResidualDeadline() {
        val sdk = FullCollectorSdk(47, mapOf(Slot.PATHS to Reader {
            Thread.sleep(5000)
            sample()
        }))
        sdk.use {
            Thread.currentThread().interrupt()
            try {
                assertEquals(Status.CANCELLED, sdk.collect(id, grant, frame(grant), 1).status)
                assertTrue(Thread.currentThread().isInterrupted)
            } finally {
                Thread.interrupted()
            }
            val late = sdk.collect(id, grant, frame(grant), 4971)
            assertEquals(Status.TIMEOUT, late.status)
            assertNull(late.request)
        }
    }
}
