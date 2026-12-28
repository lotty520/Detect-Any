package com.detectany.online

import a.d as CandidateSubmission
import a.e as CandidateTransport
import android.os.Bundle
import com.detectany.candidate.UsbBatch
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.Wire
import org.junit.Test

/** One approved test binding. No public L2 constructor, fallback, real results or frames in diagnostics. */
class LocalL2Test {
    @Test fun approvedLocalRound() {
        UsbBatch("local-l2").use { batch ->
            val cold = System.nanoTime()
            System.loadLibrary("local_smaps")
            val transport = CandidateTransport("127.0.0.1", batch.port)
            val app = InstrumentationRegistry.getInstrumentation().targetContext
            // LocalCoverage keeps one row per source until the offline diagnostic consumes it.
            publicFullReader(app).use { reader ->
                repeat(batch.size()) { index ->
                    val start = if (index == 0) cold else System.nanoTime()
                    round(start, reader, transport, batch.token(index), batch.size() > 1)
                }
            }
        }
    }

    private fun round(start: Long, reader: FullRead, transport: CandidateTransport, key: String, batch: Boolean) {
        val harness = InstrumentationRegistry.getInstrumentation()
        fun failed(reason: String) {
            check(batch)
            harness.sendStatus(2, Bundle().apply { putString("stream", "RC3 L2 failure=$reason\n") })
        }
        val ready = System.nanoTime()
        val frame = try {
            reader.collect(start, 2_500_000_000L)
        } catch (failure: InterruptedException) {
            if (System.nanoTime() - start < 2_500_000_000L) throw failure
            return failed("TIMEOUT")
        }
        val collected = System.nanoTime()
        val decoded = CollectionDecoder.onlineFull(frame)
        val envelope = decoded.envelope
        check(envelope.plan == AndroidOnlineV2.VERSION)
        check(envelope.blocksList.map { it.itemId } == listOf(1,2,3,4,6,7,8,9,10,11,12,100))
        for (block in envelope.blocksList.filter { it.hasPayload() }) {
            val body = Wire.boundSample(block.payload.toByteArray())
            check(body.scanId == envelope.scanId && body.domainsCount == 0)
            check(block.itemId == 2 || body.groupsCount + body.sharedCount == 0)
        }
        val bytes = envelope.toByteArray()
        val encoded = System.nanoTime()
        val tier = OnlineSdk.Tier.L2
        val coverage = OnlineSdk.Coverage(decoded, tier)
        check(coverage.planned == 12 && coverage.unconfigured == 0)
        val call = CandidateSubmission(transport, key, bytes)
        val sending = System.nanoTime()
        if (sending - start >= 2_500_000_000L) return failed("TIMEOUT")
        call.a(5_000_000_000L)
        if (call.d != 200 || call.e == null) return failed(
            if (System.nanoTime() - sending >= 5_000_000_000L) "TIMEOUT" else "DELIVERY")
        val result = d.a(call.e, envelope.scanId.toByteArray(), tier, coverage)
        val end = System.nanoTime()
        if (end - start >= 7_500_000_000L) return failed("TIMEOUT")
        check(result.outputVersion == 2 && result.tier == tier && result.coverage === coverage)
        check((result.decision == OnlineSdk.Decision.DECIDED) == (result.risk != null))
        val times = listOf(start, ready, collected, encoded, sending, end).map { (it-start) / 1000 }
        val stages = times.zipWithNext { before, after -> after - before } + times.last()
        val counts = with(coverage) { listOf(complete, partial, restricted, unavailable, unconfigured) }
        harness.sendStatus(2, Bundle().apply {
            putString("stream", "RC3 L2 coverage=${counts.joinToString(",")} us=${stages.joinToString(",")}\n")
        })
    }
}
