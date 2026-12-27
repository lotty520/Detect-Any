package com.detectany.app

import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.hostingTemplate
import com.detectany.engine.MemoryFacts
import com.detectany.core.nativeplatform.views.MapsParser
import com.detectany.sdk.internal.MemoryReader
import com.detectany.protocol.Wire
import com.detectany.identity.ModuleFamily
import org.junit.Assert.*
import org.junit.Test

class PilotMemoryFixtureTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)

    private fun mixed(prefix: String, base: Int, same: Boolean = false): ByteArray {
        val home = "/data/app/~~group/$prefix-home"
        val other = if (same) home else "/data/app/~~group/$prefix-other"
        fun module(kind: ModuleFamily) = hostingTemplate.names.entries.first { it.value == kind }.key
        val span = "${base.toString(16)}-${(base + 4096).toString(16)}"
        val mappings = listOf(
            "$span r-xp 0 00:00 0 /memfd:libzygisk-$prefix",
            "5000-6000 r-xp 0 00:00 0 /$prefix/libart.so",
            "6000-7000 r-xp 0 00:00 0",
        )
        val dirty = listOf("5000-6000 r-xp", "Private_Dirty: 3 kB")
        val fds = listOf("/data/adb/$prefix")
        val loaders = listOf(
            "$home/base.apk!/lib/arm64-v8a/libdetectany_native.so\t$base",
            "$other/lib/arm64/${module(ModuleFamily.ENGINE)}\t$base",
            "$other/lib/arm64/${module(ModuleFamily.BRIDGE)}\t$base",
            "/$prefix/extra.so\t${base + 4096}",
        )
        val round = MemoryMapCollector(
            mapsReader = { mappings }, smapsReader = { dirty }, fdNames = { fds }, solist = { loaders },
            rwxProbe = { 0 }, installation = { "$home/base.apk" to emptyArray() },
        ).observeOnce()
        val legacy = round.collect(input)
        val bytes = MemoryTrial.encode(round)
        val steps = mutableListOf<String>()
        val sdk = MemoryReader(extendedTable(),
            installation = { steps.add("source"); "$home/base.apk" to emptyArray() },
            loaders = { steps.add("loaders"); loaders },
            mappings = { steps.add("maps"); MapsParser.checked(mappings) },
            dirtyPages = { starts ->
                steps.add("smaps")
                val indexed = MapsParser.parseSmapsPrivateDirty(dirty)
                starts.count { (indexed[it] ?: 0L) > 0 }
            },
            visibility = { steps.add("visibility"); 0 },
            descriptors = { steps.add("descriptors"); fds })
        assertArrayEquals(bytes, sdk.read().data)
        assertEquals(listOf("loaders", "maps", "smaps", "visibility", "descriptors", "source"), steps)
        val facts = MemoryTrial.compare(bytes, legacy)
        assertEquals(if (same) 6 else 7, legacy.findings.size)
        assertEquals(1, facts.labels.size)
        assertEquals(1, facts.execAnon)
        assertEquals(1, facts.uncovered)
        assertTrue(facts.reviewed && facts.smapsRead)
        assertThrows(IllegalStateException::class.java) {
            MemoryTrial.compare(bytes, legacy.copy(findings = legacy.findings.reversed()))
        }
        return bytes
    }

    @Test fun compareAllSevenRulesAndKeepRawDataLocal() {
        assertArrayEquals(mixed("first", 4096), mixed("second", 8192))
        mixed("first", 4096, same = true)
    }

    @Test fun sdkSkipsUnusedInputsAndRejectsOverflow() {
        fun read(size: Int) = MemoryReader(extendedTable(),
            installation = { error("Source unavailable") }, loaders = { emptyList() },
            mappings = { MapsParser.checked(listOf("1000-2000 r-xp 0 00:00 0")) },
            dirtyPages = { error("Unexpected smaps") }, visibility = { -1 },
            descriptors = { List(size) { "/data/adb/fixture" } }).read()
        val restricted = Wire.memoryTrial(read(64).data)
        assertFalse(restricted.smapsRead)
        assertFalse(restricted.reviewed)
        assertEquals(64, restricted.descriptors)
        assertThrows(IllegalArgumentException::class.java) { read(65) }
    }

    @Test fun restrictedAndFailedAreNotInvisible() {
        fun run(rows: List<String>): MemoryFacts {
            val round = MemoryMapCollector(mapsReader = { rows }, smapsReader = { emptyList() },
                fdNames = { listOf("/data/adb/fixture") }, solist = { emptyList() },
                rwxProbe = { -1 }).observeOnce()
            val result = round.collect(input)
            return MemoryTrial.compare(MemoryTrial.encode(round), result)
        }
        val limited = run(listOf("1000-2000 r-xp 0 00:00 0"))
        assertEquals(MemoryFacts.Visibility.UNAVAILABLE, limited.visibility)
        assertEquals(1, limited.descriptors)
        val failed = run(listOf("invalid"))
        assertEquals(MemoryFacts.Visibility.FAILED, failed.visibility)
        assertEquals(0, failed.descriptors)
    }

    @Test fun retainEveryLocalFindingAtOverflow() {
        val round = MemoryMapCollector(mapsReader = { listOf("1000-2000 r-xp 0 00:00 0") },
            fdNames = { List(65) { "/data/adb/fixture" } }, solist = { emptyList() },
            rwxProbe = { 1 }).observeOnce()
        assertEquals(65, round.collect(input).findings.size)
        assertThrows(IllegalStateException::class.java) { MemoryTrial.encode(round) }
    }
}
