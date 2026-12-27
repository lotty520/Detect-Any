package com.detectany.sdk

import com.detectany.sdk.QuickCollectorSdk.Status
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class ScanWindowTest {
    private val window = ScanWindow()
    private fun id(n: Int) = ByteString.copyFrom(ByteArray(16) { n.toByte() })

    @Test fun capacityExpiryAndClockRollback() {
        repeat(64) { window.claim(id(it), 100, 1) }
        fun rejected(status: Status, n: Int, now: Long) {
            val error = assertThrows(Refused::class.java) { window.claim(id(n), 200, now) }
            assertEquals(status, error.status)
        }
        rejected(Status.DUPLICATE, 1, 2)
        rejected(Status.BUSY, 64, 99)
        window.claim(id(64), 200, 100)
        rejected(Status.REJECTED, 1, 99)
        rejected(Status.REJECTED, 1, 200)
        rejected(Status.DUPLICATE, 64, 100)
    }

    @Test fun onlyOneCallerClaimsTheScan() {
        val pool = Executors.newFixedThreadPool(8)
        val start = CountDownLatch(1)
        try {
            val attempts = List(32) {
                pool.submit<Status> {
                    start.await()
                    try {
                        window.claim(id(1), 100, 10)
                        Status.OK
                    } catch (e: Refused) {
                        e.status
                    }
                }
            }
            start.countDown()
            val results = attempts.map { it.get(3, TimeUnit.SECONDS) }
            assertEquals(1, results.count { it == Status.OK })
            assertEquals(31, results.count { it == Status.DUPLICATE })
        } finally {
            pool.shutdownNow()
        }
    }
}
