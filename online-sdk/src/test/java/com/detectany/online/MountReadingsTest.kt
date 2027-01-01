package com.detectany.online

import com.detectany.online.OnlineSdk.Tier
import com.detectany.protocol.ObservationV4.*
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.util.Collections.enumeration

class MountReadingsTest {
    @Test fun fixedSourcesPreserveOriginalRowsAndDuplicateStats() {
        for (tier in listOf(Tier.L2,Tier.L3)) {
            val line = "11 9 0:1 / /example/\u6d4b\u8bd5 ro - ext4 /dev/block/test ro"
            val device = "device demo mounted on /example/\u6d4b\u8bd5 with fstype ext4"
            val reads = MountReadings({ path ->
                when (path) {
                    "/proc/self/mountinfo" -> listOf(line)
                    "/proc/self/mountstats" -> listOf(device,"  unrelated",device)
                    "/proc/filesystems" -> listOf("nodev\ttmpfs")
                    else -> error("unexpected source")
                }
            }, { it("dev:/dev","16") })
            val reader = PlatformReadings(tier, model = { "test model" }, mounts = reads)
            val rows = reader.read(Field.MOUNT).rows.associate { it.key() to it.value().decodeToString() }
            assertEquals(mapOf("info:0" to line, "stats:0" to "$device\n$device","fs:0" to "nodev\ttmpfs",
                "dev:/dev" to "16","stable" to "1"),rows)
            assertEquals("test model",reader.read(Field.DEVICE).rows.single().value().decodeToString())
            reader.close()
            assertThrows(IOException::class.java) { reader.read(Field.MOUNT) }
        }
    }

    @Test fun limitedReadAndBudgetNeverLookComplete() {
        val blocked = MountReadings({ throw SecurityException() }, {})
        assertEquals(State.UNAVAILABLE,blocked.read {}.state)
        val partial = MountReadings({ throw IOException() }, { it("dev:/dev","16") })
        assertEquals(State.PARTIAL,partial.read {}.state)
        val huge = MountReadings({ listOf("x".repeat(Field.MOUNT.maxBytes+1)) }, {})
        assertThrows(IOException::class.java) { huge.read {} }
        val quick = PlatformReadings(Tier.L1, mounts = huge, model = { error("unexpected") },
            systemStore = { error("unexpected") })
        for (field in listOf(Field.DEVICE, Field.MOUNT, Field.CERTIFICATE))
            assertThrows(IOException::class.java) { quick.read(field) }
    }

    @Test fun systemOnlyWithoutAliasOrLocalMatching() {
        val aliases = listOf("user:ignored", "system:ok","system:blocked")
        val seen = mutableListOf<String>()
        val result = certificateRows(enumeration(aliases), {}) {
            seen.add(it)
            if (it.endsWith("blocked")) throw SecurityException()
            byteArrayOf(1,2,3)
        }
        assertEquals(aliases.drop(1),seen)
        assertEquals(State.PARTIAL,result.state)
        assertEquals("system:0",result.rows.single().key())
        assertArrayEquals(byteArrayOf(1,2,3),result.rows.single().value())
        assertEquals(State.UNAVAILABLE,certificateRows(enumeration(emptyList()),{}) { null }.state)
        assertEquals(State.RESTRICTED,systemCertificates({ throw SecurityException() },{}).state)
        assertThrows(IOException::class.java) {
            certificateRows(enumeration(aliases),{ throw IOException() }) { error("cancelled") }
        }
    }
}
