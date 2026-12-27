package com.detectany.app

import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.protocol.v1.*
import com.detectany.sdk.QuickCollectorSdk
import com.detectany.sdk.QuickCollectorSdk.Status
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test

class PilotSdkTest {
    private val local = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY)).targets
    private val condition = checkNotNull(local.conditions.single { it.second != null }.second)
    private val round = PilotRound(1, 2, 3, 4)
    private val request = round.plan.request
    private val grant = round.grant
    private fun frame(g: SessionGrant) = SessionResponse.newBuilder().setMajor(1).setMinor(0)
        .setRequestId(request).setStatus(SessionStatus.GRANTED).setGrant(g).build().toByteArray()

    @Test fun localTableIncludesOrderAndCondition() {
        fun invalid(paths: List<String> = local.paths, keys: List<String> = local.properties, match: String = condition) {
            assertThrows(IllegalArgumentException::class.java) { QuickCollectorSdk(paths, keys, match).close() }
        }
        invalid(paths = local.paths.reversed())
        invalid(paths = local.paths.drop(1) + "/unapproved")
        invalid(keys = local.properties.reversed())
        invalid(keys = local.properties + "another")
        invalid(match = condition + "x")
        invalid(match = "x".repeat(1025))
        invalid(match = "\u0000")
    }

    @Test fun invalidFramesDoNotConsumeAnAuthorizedScan() {
        val sdk = QuickCollectorSdk(local.paths, local.properties, condition)
        sdk.use {
            fun rejected(bytes: ByteArray, now: Long = 10, approved: SessionGrant = grant, id: ByteString = request) {
                val result = sdk.collect(id, approved, bytes, now)
                assertEquals(Status.REJECTED, result.status)
                assertNull(result.request)
            }
            rejected(byteArrayOf())
            rejected(ByteArray(1 shl 17))
            rejected(frame(grant), now = 0)
            rejected(frame(grant), now = grant.expiresAtMs)
            rejected(frame(grant), id = ByteString.EMPTY)
            rejected(frame(grant), id = grant.scanId)
            rejected(frame(grant.toBuilder().setChallenge(ByteString.copyFrom(ByteArray(32))).build()))
            val invalid = grant.toBuilder().setPlan(grant.plan.toBuilder().setRegistryVersion(2)).build()
            rejected(frame(invalid), approved = invalid)
            Thread.currentThread().interrupt()
            try {
                assertEquals(Status.CANCELLED, sdk.collect(request, grant, frame(grant), 10).status)
                assertTrue(Thread.currentThread().isInterrupted)
            } finally {
                Thread.interrupted()
            }
            // A host JVM has no Android JNI library. A failed read must consume this scan.
            val failed = sdk.collect(request, grant, frame(grant), 10)
            assertEquals(Status.UNAVAILABLE, failed.status)
            assertNull(failed.request)
            assertEquals(Status.DUPLICATE, sdk.collect(request, grant, frame(grant), 10).status)
        }
        sdk.close()
        assertEquals(Status.CLOSED, sdk.collect(request, grant, frame(grant), 10).status)
    }
}
