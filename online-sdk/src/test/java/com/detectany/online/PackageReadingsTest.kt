package com.detectany.online

import com.detectany.core.nativeplatform.views.AppViews.Visible
import com.detectany.online.PackageTable.Target
import com.detectany.protocol.ObservationV4
import com.detectany.protocol.ObservationV4.*
import com.detectany.protocol.Contract
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class PackageReadingsTest {
    private val pin = "a".repeat(64)
    private val name = "org.example.fixture"
    private val component = "$name/.Service"
    private val target = Target(listOf(name))
    private val table = PackageTable(7, listOf(target), listOf(name), setOf(name), emptySet(), setOf("org.allowed"))
    private val visible = Visible(null, "test")
    private fun Reading.values() = rows.map { it.value().decodeToString() }

    @Test fun emptyOrOutsidePlanNeverTouchesPlatform() {
        val empty = PackageTable(1,emptyList(),emptyList(),emptySet(),emptySet(),emptySet())
        val guard = PackageReadings(empty,{ _, _ -> error("query") },{ error("settings") },{ error("profile") })
        assertEquals(State.UNCONFIGURED, guard.applications {}.state)
        assertEquals(State.UNCONFIGURED, guard.services {}.state)
        val quick = PlatformReadings(OnlineSdk.Tier.L1, packages = guard)
        for (field in listOf(Field.APPLICATION,Field.SERVICE))
            assertThrows(IOException::class.java) { quick.read(field) }
        assertThrows(IOException::class.java) { guardForCancellation().applications { throw IOException() } }
    }

    private fun guardForCancellation() =
        PackageReadings(table,{ _, _ -> error("query") },{ error("settings") },{ error("profile") })

    @Test fun firstVisibleAndPinPrecedencePreserveUnknown() {
        val protected = Target(listOf(name),listOf(pin),listOf("marker"))
        val marked = Target(listOf(name),content = listOf("marker"))
        val all = PackageTable(7,listOf(target,protected,protected,protected,marked,marked,target),
            emptyList(),emptySet(),emptySet(),emptySet())
        var count = 0
        var probes = 0
        val readings = PackageReadings(all,{ _, signing ->
            assertEquals(count in 1..3,signing)
            when (count++) {
                1 -> Visible(pin.uppercase(),null)
                2 -> Visible("b".repeat(64),null)
                6 -> null
                else -> visible
            }
        },{ error("settings") },{ error("profile") }) { _, markers, _ ->
            if (++probes == 1) markers.toSet() else throw IOException()
        }.applications {}
        assertEquals(listOf("7","V","E","D","U","C","X","N"), readings.values())
        assertEquals(State.PARTIAL,readings.state)
        assertEquals(2,probes)
    }

    @Test fun onlyOnePinnedDirectoryStateLeavesTheReader() {
        fun withPath(path: String) = PackageTable(7,listOf(target),emptyList(),emptySet(),emptySet(),emptySet(),path)
        val path = "/data/data/$name"
        assertThrows(IllegalArgumentException::class.java) { withPath("$path/files") }
        for (code in "DNRU") {
            var calls = 0
            val reads = PackageReadings(withPath(path),{ _, _ -> visible },{ null },{ emptyMap() },
                metadata = { assertEquals(path,it); calls++; code })
            val apps = reads.applications {}
            assertEquals(1,calls)
            assertEquals(listOf("7","V",code.toString()),apps.values())
            assertEquals(if (code in "RU") State.PARTIAL else State.COMPLETE,apps.state)
            val id = ByteArray(16)
            val frame = Field.values().filter { it.firstTier <= 2 }.associateWith {
                if (it == Field.APPLICATION) apps else Reading(State.UNCONFIGURED,emptyList())
            }
            val bytes = ObservationV4.encode(2,id,frame)
            assertFalse(bytes.decodeToString().contains(name))
            assertEquals("p0",ObservationV4.decode(2,id,bytes).getValue(Field.APPLICATION).rows.last().key())
            for (bad in listOf(Row("p1","D".toByteArray()),Row("p0",path.toByteArray()),Row("p0","V".toByteArray()))) {
                assertThrows(Contract.Rejection::class.java) {
                    ObservationV4.encode(2,id,frame + (Field.APPLICATION to Reading(State.COMPLETE,apps.rows.dropLast(1)+bad)))
                }
            }
        }
    }

    @Test fun deniedQueryDoesNotEraseIndependentTargets() {
        val another = "org.other.fixture"
        val targets = PackageTable(7,listOf(target,Target(listOf(name,another))),listOf(name,another),
            setOf(name),emptySet(),setOf("org.allowed"))
        val source = PackageReadings(targets,{ pkg,_ -> if (pkg == name) throw SecurityException() else visible },
            { component },{ error("profile") })
        val apps = source.applications {}
        assertEquals(State.PARTIAL,apps.state)
        assertEquals(listOf("7","N","V"),apps.values())
        val services = source.services {}
        assertEquals(State.PARTIAL,services.state)
        assertEquals(listOf("7","N","I","1,1,1"),services.values())
    }

    @Test fun deniedSettingsPreserveVisibleRemoteWithoutEnabledEvidence() {
        val source = PackageReadings(table,{ _,_ -> visible },{ throw SecurityException() },{ error("profile") })
        val services = source.services {}
        assertEquals(State.PARTIAL,services.state)
        assertEquals(listOf("7","U"),services.values())
        assertThrows(IOException::class.java) { source.services { throw IOException("cancelled") } }
    }

    @Test fun resultsOnlyOnBothTiers() {
        for (tier in listOf(OnlineSdk.Tier.L2,OnlineSdk.Tier.L3)) {
            val source = PackageReadings(table,{ _, _ -> visible },
                { "$component:$name/.Second:org.other.fixture/.Service:org.allowed/.Example" },{ error("profile") })
            val reader = PlatformReadings(tier,packages=source)
            val level = tier.ordinal+1
            val fields = Field.values().filter { it.firstTier <= level }.associateWith {
                if (it == Field.APPLICATION || it == Field.SERVICE) reader.read(it)
                else Reading(State.UNAVAILABLE,emptyList())
            }.toMutableMap()
            val id = ByteArray(16)
            val bytes = ObservationV4.encode(level,id,fields)
            assertFalse(bytes.decodeToString().contains("org."))
            val decoded = ObservationV4.decode(level,id,bytes)
            assertEquals(listOf("7","V"),decoded.getValue(Field.APPLICATION).values())
            assertEquals(listOf("7","E","1,1,1","1,1,1","0,3,1"),decoded.getValue(Field.SERVICE).values())
            for (field in listOf(Field.APPLICATION,Field.SERVICE)) {
                fields[field] = Reading(State.COMPLETE,listOf(Row("version","7".toByteArray()),
                    Row(if (field == Field.APPLICATION) "a0" else "s0","org.app".toByteArray())))
                assertThrows(Contract.Rejection::class.java) { ObservationV4.encode(level,id,fields) }
                fields[field] = decoded.getValue(field)
            }
            reader.close()
            assertThrows(IOException::class.java) { reader.read(Field.SERVICE) }
        }
    }
}
