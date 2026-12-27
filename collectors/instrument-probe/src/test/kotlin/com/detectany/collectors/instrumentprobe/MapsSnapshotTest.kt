package com.detectany.collectors.instrumentprobe

import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals

class MapsSnapshotTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)
    private val clean = listOf("1000-2000 r--p 0 00:00 0")
    private val sample = listOf("1000-5000 rwxp 0 00:00 0", "6000-7000 r-xp 0 00:00 0 /sdcard/frida-agent.so")
    private val expected = listOf("frida.maps.frida-agent", "frida.rwx.anon_clusters", "frida.external_mapping")

    private fun collector(read: () -> List<String>) = InstrumentProbeCollector(
        mapsLines = read, threadComms = { listOf("main") }, dbusPorts = { emptyList() },
    )

    private fun InstrumentProbeCollector.ids(expectedStatus: CollectorResult.Status = CollectorResult.Status.OK): List<String> {
        val result = collect(input)
        assertEquals(expectedStatus, result.status)
        return result.findings.map { it.ruleId }
    }

    @Test fun oneObservationKeepsBothThreadViewsAndSharedMappings() {
        var maps = 0
        var threads = 0
        val source = InstrumentProbeCollector(
            mapsLines = {
                maps++
                listOf("1000-2000 r-xp 0 00:00 0 /sdcard/libfrida-agent.so", sample.first())
            },
            threadComms = { if (++threads == 1) listOf("gum-js-loop") else listOf("gmain", "gdbus") },
            dbusPorts = { emptyList() },
        )
        val round = source.observeOnce()
        val result = round.collect(input)
        val facts = checkNotNull(round.observation)
        assertEquals(1, maps)
        assertEquals(2, threads)
        assertEquals(listOf(17), facts.masks)
        assertEquals(2, facts.external)
        assertEquals(1, facts.threads)
        assertEquals(3, facts.glib)
        assertEquals(16384L, facts.bytes)
        assertEquals("NOT_PLANNED", facts.quality["endpointRead"])
        assertEquals(2, result.findings.count { it.raw["sameMappingAs"] == "frida.maps.frida-agent" })
        val overflow = collector { List(65) { sample.last() } }.observeOnce()
        assertEquals(2, overflow.collect(input).findings.size)
        assertEquals(null, overflow.observation)
    }

    @Test fun readOncePerRoundInOriginalOrder() {
        var calls = 0
        val probe = collector { if (++calls == 1) sample else clean }
        assertEquals(expected, probe.ids())
        assertEquals(1, calls)
        assertEquals(emptyList(), probe.ids())
        assertEquals(2, calls)
    }

    @Test fun transientFailureIsNotCached() {
        for (throws in listOf(false, true)) {
            var calls = 0
            val probe = collector {
                if (++calls > 1) sample else if (throws) throw java.io.IOException() else emptyList()
            }
            assertEquals(expected.drop(1), probe.ids(CollectorResult.Status.DEGRADED))
            assertEquals(2, calls)
        }
    }

    @Test fun incompleteThreadNamesPreserveHitsAndPreventNegativeInferences() {
        val result = InstrumentProbeCollector({ clean }, { listOf("gum-js-loop", "") }, { emptyList() }).collect(input)
        assertEquals(CollectorResult.Status.DEGRADED, result.status)
        assertEquals("PARTIAL", result.meta["threadsRead"])
        assertEquals("PARTIAL", result.meta["glibRead"])
        assertEquals("1", result.meta["threadHits"])
        assertEquals("frida.thread.gum-js-loop", result.findings.single().ruleId)
    }

    @Test fun unreadableInputsWithoutACompletedEndpointAreBlocked() {
        val result = InstrumentProbeCollector({ emptyList() }, { listOf("") }, { listOf(-1) }).collect(input)
        assertEquals(CollectorResult.Status.BLOCKED, result.status)
        assertEquals("UNAVAILABLE", result.meta["endpointRead"])
    }

    @Test fun concurrentRoundsNeverShareAList() {
        val barrier = CyclicBarrier(2)
        val probe = collector {
            barrier.await(3, TimeUnit.SECONDS)
            if (Thread.currentThread().name == "sample") sample else clean
        }
        fun start(name: String) = FutureTask { probe.ids() }.also { Thread(it, name).start() }
        val first = start("sample")
        val second = start("clean")
        assertEquals(expected, first.get(5, TimeUnit.SECONDS))
        assertEquals(emptyList(), second.get(5, TimeUnit.SECONDS))
    }
}
