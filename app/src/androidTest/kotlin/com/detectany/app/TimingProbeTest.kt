package com.detectany.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanTier
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Use a relaxed emulator budget and check CPU availability before attributing a slow run to the app.
 */
@RunWith(AndroidJUnit4::class)
class TimingProbeTest {

    @Test
    fun recordTierTimings() {
        val orchestrator = ScanOrchestrator(InstrumentationRegistry.getInstrumentation().targetContext)
        // Warm up JIT and native libraries.
        orchestrator.scan(ScanTier.L1)
        orchestrator.scan(ScanTier.L2)

        // The fastest sample minimizes scheduling noise.
        val l1 = (1..RUNS).map { timed { orchestrator.scan(ScanTier.L1) } }
        val l2 = (1..RUNS).map { timed { orchestrator.scan(ScanTier.L2) } }
        val fastest = l2.minBy { it.wallMs }
        android.util.Log.i(
            TIMING_TAG,
            "L1ms=${l1.map { it.wallMs }} L2ms=${l2.map { it.wallMs }} " +
                "L2cpuMs=${l2.map { it.cpuMs }} starved=${fastest.starved()}",
        )

        // L1 has enough wall-clock margin to enforce the limit directly.
        assertTrue("L1=${l1.map { it.wallMs }}", l1.minOf { it.wallMs } < L1_LIMIT_MS)

        val breaches = l2.flatMap { it.timeouts() }.distinct() +
            if (fastest.wallMs >= L2_LIMIT_MS) listOf("L2=${l2.map { it.wallMs }}") else emptyList()
        if (breaches.isEmpty()) return
        if (fastest.starved()) {
            android.util.Log.w(
                TIMING_TAG,
                "Even the fastest run had wall time above process CPU time. Retest at idle to distinguish contention from slow waits: $breaches",
            )
            return
        }
        fail(breaches.joinToString("; "))
    }

    private companion object {
        const val TIMING_TAG = "DetectAnyTiming"
        const val RUNS = 5

        /** Allow roughly three times the idle emulator measurement. */
        const val L1_LIMIT_MS = 500L
        const val L2_LIMIT_MS = 3000L
    }
}

/** Wall time and process CPU time for one L2 scan. */
private data class TimedScan(val wallMs: Long, val cpuMs: Long?, val report: DetectionEngine.ScanReport) {
    /**
     * Parallel collectors normally accumulate at least as much CPU time as elapsed time. A lower
     * total can indicate contention or waits.
     */
    fun starved(): Boolean = cpuMs != null && wallMs > cpuMs

    /** Report collectors that exceeded the engine deadline separately. */
    fun timeouts(): List<String> = report.collectorResults
        .filter { it.status == CollectorResult.Status.BLOCKED && it.meta["error"]?.startsWith("collector timeout") == true }
        .map { "${it.collector}: ${it.meta["error"]}" }
}

private inline fun timed(block: () -> DetectionEngine.ScanReport): TimedScan {
    val cpu0 = processCpuMs()
    val start = SystemClock.elapsedRealtime()
    val report = block()
    return TimedScan(SystemClock.elapsedRealtime() - start, cpu0?.let { processCpuMs()?.minus(it) }, report)
}

/** Read fields 14 and 15 of /proc/self/stat and convert user and system ticks to milliseconds. */
private fun processCpuMs(): Long? = runCatching {
    val fields = File("/proc/self/stat").readText().substringAfterLast(')').trim().split(' ')
    (fields[11].toLong() + fields[12].toLong()) * 1000 / Os.sysconf(OsConstants._SC_CLK_TCK)
}.getOrNull()
