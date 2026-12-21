package com.detectany.app

import android.os.Debug
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.instrumentprobe.InstrumentProbeCollector
import com.detectany.collectors.memmap.MapsParser
import com.detectany.collectors.memmap.MemoryMapAnalyzer
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.engine.ScanCoverage
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.ProcSelfReads
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Opt in to repeated L2 samples with -e mapsRuns 20. Never log addresses or paths. */
class MapsPerformanceTest {
    private val source = File("/proc/self/maps")
    private fun allocated() = Debug.getRuntimeStat("art.gc.bytes-allocated")?.toLongOrNull()

    @Test
    fun sampleMaps() {
        val args = InstrumentationRegistry.getArguments()
        val runs = args.getString("mapsRuns")?.toIntOrNull()?.coerceIn(0, 50) ?: 0
        val tag = args.getString("mapsTag")?.takeIf { it.matches(Regex("[a-zA-Z0-9]+")) } ?: "test"
        if (runs > 0) {
            val app = ScanOrchestrator(InstrumentationRegistry.getInstrumentation().targetContext)
            repeat(runs + 1) { index ->
                val before = allocated()
                val report = app.scan(ScanTier.L2)
                val bytes = allocated()?.let { if (before != null) it - before else null }
                fun ms(id: CollectorId) = report.collectorResults.single { it.collector == id }.meta["elapsedMs"]
                val findings = report.collectorResults.flatMap { it.findings } + report.extraFindings
                val keys = findings.map { "${it.ruleId}:${it.confidence}" }.sorted()
                val coverage = report.coverage.collectors
                val states = coverage.map { "${it.id}:${it.status}:${it.reason}" }
                val timeouts = coverage.count { it.reason == ScanCoverage.Reason.TIMEOUT }
                println("NM-$tag l2 $index ${report.elapsedMs} ${ms(CollectorId.C6_MEMORY_MAP)} " +
                    "${ms(CollectorId.C9_INSTRUMENTATION)} $bytes $timeouts ${keys.hashCode()} ${states.hashCode()} " +
                    "${report.verdict.riskScore} ${report.verdict.conclusive} ${findings.size}")
            }
            var reads = 0
            var bytes = 0L
            val probe = InstrumentProbeCollector(
                mapsLines = {
                    reads++
                    val data = requireNotNull(ProcSelfReads.readBytes(source.path))
                    bytes += data.size
                    data.toString(Charsets.ISO_8859_1).lines()
                },
                threadComms = { emptyList() }, dbusPorts = { emptyList() },
            )
            probe.collect(ScanInput(ScanTier.L2, android.os.Build.VERSION.SDK_INT, 35, null, null))
            println("NM-$tag c9 $reads $bytes")
        }
        val sample = source.readBytes()
        val entries = reference(sample)
        assertTrue(entries.isNotEmpty())
        assertNotNull("real maps must use the native path", ProbeJni.parseMaps(sample))
        assertTrue("maps entries differ", entries == MapsParser.parseSnapshot(sample))
        if (runs == 0) return
        println("NM-$tag input ${sample.size} ${entries.size}")
        // Same immutable input, alternating order to distribute JIT and GC effects.
        repeat(runs + 2) { i ->
            for (native in listOf(i % 2 == 0, i % 2 != 0)) {
                val before = allocated()
                val start = System.nanoTime()
                val actual = if (native) MapsParser.parseSnapshot(sample) else reference(sample)
                val micros = (System.nanoTime() - start) / 1000
                val bytes = allocated()?.let { if (before != null) it - before else null }
                assertTrue("maps entries differ", entries == actual)
                val name = if (native) "native" else "ref"
                if (i >= 2) println("NM-$tag parse $name $micros $bytes")
            }
        }
    }

    private fun reference(bytes: ByteArray) =
        MapsParser.parse(bytes.inputStream().bufferedReader().use { it.readLines() })

    @Test
    fun replaySameBytesAndFindings() {
        val data = ("1000-2000 r-xp 00000000 00:00 0 /memfd:jit-cache-zygisk (deleted)\n" +
            "3000-4000 rw-p 0 00:00 0 [anon:sample]\n" +
            "5000-6000 ---p 0 00:00 0\n" +
            "7000-8000 r--s 0 00:00 0 /data/\u6587\u4ef6 name /suffix\n" +
            "9000-A000 r-xp 0 00:00 0 /data/\u6587\u4ef6.so\n" +
            "A000-B000 r-xp 0 00:00 0 /data/one\u2003/two\n").toByteArray()
        assertNotNull(ProbeJni.parseMaps(data))
        val expected = reference(data)
        val actual = MapsParser.parseSnapshot(data)
        assertEquals(expected, actual)
        fun analyze(rows: List<com.detectany.collectors.memmap.MapEntry>) =
            MemoryMapAnalyzer.analyze(rows, emptyMap(), emptyList(), listOf("lib.so\t4096"), 1)
        assertTrue(analyze(expected).isNotEmpty())
        assertEquals(analyze(expected), analyze(actual))
        val fallback = "1-2 r--p 0 00:00 0 /x".toByteArray()
        assertTrue(ProbeJni.parseMaps(fallback) == null)
        assertEquals(reference(fallback), MapsParser.parseSnapshot(fallback))
        for (bad in listOf("", "incomplete\n", "1-2 r--p 0 00:00 0\ninvalid\n", "2-1 r--p 0 00:00 0\n")) {
            assertTrue(runCatching { MapsParser.parseSnapshot(bad.toByteArray()) }.exceptionOrNull() is IllegalStateException)
        }
    }
}
