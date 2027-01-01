package com.detectany.online

import com.detectany.online.OnlineSdk.Tier
import com.detectany.protocol.ObservationV4
import com.detectany.protocol.ObservationV4.*
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.IOException

class PlatformReadingsTest {
    @Test fun digestCoversEveryByteAndNeverFallsBackToDex() {
        val file = File.createTempFile("shark-base-", ".apk")
        try {
            assertNull(installedApkDigest(file, false) {})
            file.writeText("abc")
            assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                installedApkDigest(file, false) {}!!.decodeToString())
            assertNull(installedApkDigest(file, true) {})
            file.writeBytes(ByteArray(131073) { it.toByte() })
            val first = installedApkDigest(file, false) {}!!
            file.appendBytes(byteArrayOf(0))
            assertFalse(first.contentEquals(installedApkDigest(file, false) {}!!))
            var count = 0
            assertThrows(IOException::class.java) {
                installedApkDigest(file, false) { if (++count == 2) throw IOException("cancelled") }
            }
            assertEquals(2,count)
            for (tier in Tier.values()) {
                val reader = PlatformReadings(tier,wholeApk = true,code = { fail("Legacy fallback"); 0L })
                assertEquals(State.UNAVAILABLE, reader.read(Field.CODE).state)
            }
        } finally { file.delete() }
    }

    @Test fun guardReadsAreIndependentAndNeverComparedLocally() {
        for (tier in Tier.values()) {
            val reader = PlatformReadings(tier,certificate = { byteArrayOf(1,2) },
                code = { 0xffffffffL },tracer = { -1L })
            assertArrayEquals(byteArrayOf(1,2),reader.read(Field.SIGNING).rows.single().value())
            assertEquals("4294967295",reader.read(Field.CODE).rows.single().value().decodeToString())
            assertEquals(State.UNAVAILABLE,reader.read(Field.TRACE).state)
            val missing = PlatformReadings(tier,certificate = { error("No signer") },
                code = { -1L },tracer = { 0L })
            assertEquals(State.UNAVAILABLE,missing.read(Field.SIGNING).state)
            assertEquals(State.UNAVAILABLE,missing.read(Field.CODE).state)
            assertEquals("0",missing.read(Field.TRACE).rows.single().value().decodeToString())
        }
    }

    @Test fun fixedReadsIgnoreDirectoryVisibility() {
        for (tier in Tier.values()) {
            val paths = mutableListOf<String>()
            val reader = PlatformReadings(tier, stat = {
                paths.add(it)
                when (paths.size) {
                    1 -> throw SecurityException()
                    2 -> throw IOException()
                    3 -> 4
                    else -> 2
                }
            }, directory = { error("No parent listing") })
            val result = reader.read(Field.PATH)
            assertEquals(if (tier == Tier.L1) 4 else 33,paths.distinct().size)
            assertEquals(paths,result.rows.map { it.key() })
            assertEquals(listOf("1","0","4","2"),result.rows.take(4).map { it.value().decodeToString() })
            assertEquals(State.PARTIAL,result.state)
            reader.close()
            assertThrows(IOException::class.java) { reader.read(Field.PATH) }
        }
    }

    @Test fun propertyRowsRemainDistinctAndNoAreaFallback() {
        for (tier in Tier.values()) {
            val level = tier.ordinal + 1
            fun encode(value: String): ByteArray {
                val name = PropertyInputs.names()[1]
                val reader = PlatformReadings(tier, stat = { 2 }, properties = {
                    check(level != 1)
                    mapOf(name to value)
                }, direct = { if (it == name) value else null }, directory = { null })
                val fields = Field.values().filter { it.firstTier <= level }.associateWith(reader::read)
                if (level > 1) assertEquals(State.UNAVAILABLE, fields.getValue(Field.PROPERTY_AREA).state)
                val bytes = ObservationV4.encode(level,ByteArray(16),fields)
                val rows = ObservationV4.decode(level,ByteArray(16),bytes).getValue(Field.PROPERTY).rows
                assertEquals(value, rows.single().value().decodeToString())
                assertEquals("p:" + name,rows.single().key())
                return bytes
            }
            assertFalse(encode("sample-A").contentEquals(encode("sample-B")))
        }
        val empty = PlatformReadings(Tier.L2,properties = { emptyMap() },direct = { error("Empty source") })
        assertEquals(State.UNAVAILABLE,empty.read(Field.PROPERTY).state)
        val normal = object : File("fixture") {
            override fun canRead() = true
            override fun length() = 1L
        }
        val reader = PlatformReadings(Tier.L2,directory = { arrayOf(normal) })
        assertEquals("0",reader.read(Field.PROPERTY_AREA).rows.single().value().decodeToString())
    }

    @Test fun unreadableAreaNeverDiscardsAResolvedPathOrProperty() {
        for (tier in listOf(Tier.L2,Tier.L3)) {
            var calls = 0
            val reader = PlatformReadings(tier,stat = { if (++calls == 1) 1 else 2 },
                properties = { mapOf("example" to "present") },direct = { null },directory = { null })
            val path = reader.read(Field.PATH)
            val property = reader.read(Field.PROPERTY)
            val area = reader.read(Field.PROPERTY_AREA)
            assertEquals(State.PARTIAL,path.state)
            assertEquals(33,path.rows.size)
            assertEquals("2",path.rows.last().value().decodeToString())
            assertEquals(State.COMPLETE,property.state)
            assertEquals("present",property.rows.single().value().decodeToString())
            assertEquals(State.UNAVAILABLE,area.state)
            assertTrue(area.rows.isEmpty())
        }
    }

    @Test fun quickUsesFixedNamesThenFallbackThenBootRecheck() {
        val keys = PropertyInputs.names().asList()
        assertEquals(17, keys.distinct().size)
        val calls = mutableListOf<String>()
        val reader = PlatformReadings(Tier.L1, properties = { error("unexpected enumeration") },
            direct = { name ->
                calls.add(name)
                if (name == keys[6] && calls.size <= 17) null else calls.size.toString()
            })
        val values = reader.read(Field.PROPERTY).rows.associate { it.key() to it.value().decodeToString() }
        assertEquals(keys + keys[6] + keys.first(),calls)
        assertEquals("1", values["p:" + keys.first()])
        assertEquals("18", values["d:" + keys[6]])
        assertEquals("19", values["d:" + keys.first()])
        assertFalse(values.containsKey("p:" + keys[6]))
    }
}
