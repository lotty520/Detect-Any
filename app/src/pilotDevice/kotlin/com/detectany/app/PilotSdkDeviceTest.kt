package com.detectany.app

import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.engine.Ingress
import com.detectany.protocol.v1.SessionResponse
import com.detectany.protocol.v1.SessionStatus
import com.detectany.sdk.QuickCollectorSdk
import com.detectany.sdk.QuickCollectorSdk.Status
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class PilotSdkDeviceTest {
    @Test fun concurrentJavaApiCallsProduceOneBoundRequest() {
        val local = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY)).targets
        val files = local.paths.toMutableList()
        val keys = local.properties.toMutableList()
        val sdk = QuickCollectorSdk(files, keys, checkNotNull(local.conditions.single { it.second != null }.second))
        files.clear()
        keys.clear()
        val pool = Executors.newFixedThreadPool(2)
        try {
            repeat(2) {
                val round = PilotRound(4, 3, 2, 1)
                val id = round.plan.request
                val frame = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
                    .setStatus(SessionStatus.GRANTED).setGrant(round.grant).build().toByteArray()
                assertEquals(Status.REJECTED, sdk.collect(id, round.grant, frame, round.grant.expiresAtMs).status)
                val start = CountDownLatch(1)
                val attempts = List(2) {
                    pool.submit<QuickCollectorSdk.Result> {
                        start.await()
                        sdk.collect(id, round.grant, frame, 10)
                    }
                }
                start.countDown()
                val results = attempts.map { it.get(12, TimeUnit.SECONDS) }
                assertEquals(setOf(Status.OK, Status.DUPLICATE), results.map { it.status }.toSet())
                assertNull(results.single { it.status == Status.DUPLICATE }.request)
                val bytes = checkNotNull(results.single { it.status == Status.OK }.request)
                val facts = Ingress.validate(bytes.toByteArray(), round.plan)
                assertEquals(listOf(4, 3, 2, 1), facts.items.map { it.capability })
                assertEquals(Status.DUPLICATE, sdk.collect(id, round.grant, frame, 10).status)
            }
        } finally {
            sdk.close()
            pool.shutdownNow()
        }
    }
}
