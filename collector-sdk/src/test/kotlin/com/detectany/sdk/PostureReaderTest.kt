package com.detectany.sdk

import com.detectany.core.nativeplatform.views.DeviceViews
import com.detectany.core.nativeplatform.views.NetworkView
import com.detectany.core.nativeplatform.views.ProxySource
import com.detectany.core.nativeplatform.views.ServiceViews
import com.detectany.protocol.Wire
import com.detectany.protocol.platformtrial.Reading
import com.detectany.sdk.internal.PostureReader
import org.junit.Assert.*
import org.junit.Test

class PostureReaderTest {
    private val table = LocalServiceTargets(1)
    private fun capture(services: PostureReader.Services,
                        battery: DeviceViews.Battery? = null, region: DeviceViews.Region? = null) =
        PostureReader.encode(NetworkView(null, false, setOf(ProxySource.HTTP, ProxySource.PAC), true),
            services, false, false, false, DeviceViews.Sim(null), battery, region)

    @Test fun aliasesDoNotExposePackageOrSuffix() {
        fun read(prefix: String): FullCollectorSdk.Snapshot {
            val enabled = "$prefix.same/.A:$prefix.same/$prefix.same.A:$prefix.same/.B:other.same/.C:more.last/.D"
            return capture(PostureReader.services(table, { enabled }, { emptyMap() }))
        }
        val result = read("first")
        val renamed = read("second")
        assertArrayEquals(result.data, renamed.data)
        assertEquals(listOf(1, 1, 3, 4), result.groups)
        assertEquals(listOf(1, 1, 1, 4), result.domains)
        assertEquals(result.groups, renamed.groups)
        val sample = Wire.postureTrial(result.data)
        assertEquals(33, sample.proxies)
        assertEquals(Reading.READING_UNKNOWN, sample.vpn)
        assertEquals(Reading.READING_UNKNOWN, sample.present)
        assertTrue(sample.incomplete)
    }

    @Test fun missingMetadataDoesNotEraseSettings() {
        val denied = PostureReader.services(table, { throw SecurityException() }, { error("profiles") })
        assertTrue(denied.unavailable && denied.masks.isEmpty())
        val partial = PostureReader.services(table, { "org.example/.Service" }, { throw SecurityException() })
        assertFalse(partial.unavailable)
        assertEquals(listOf(0), partial.masks)
        val system = ServiceViews.Profile(0, 0, 0, false, true)
        val filtered = PostureReader.services(table, { "org.example/.Service" },
            { mapOf("org.example/org.example.Service" to system) })
        assertTrue(filtered.masks.isEmpty())
    }

    @Test fun configurationIsFrozenAndOverflowRejectsTheSlot() {
        val known = mutableSetOf("org.example")
        val targets = LocalServiceTargets(1, known)
        known.clear()
        fun read(n: Int) = PostureReader.services(targets, {
            (1..n).joinToString(":") { "org.example/.Service$it" }
        }, { emptyMap() })
        assertEquals(List(64) { 1 }, read(64).masks)
        assertThrows(IllegalArgumentException::class.java) { read(65) }
        assertThrows(IllegalArgumentException::class.java) {
            LocalServiceTargets(1, markers = setOf("x".repeat(256)))
        }
    }

    @Test fun batteryAndRegionOnlyRetainApplicableFields() {
        val empty = PostureReader.Services(false)
        val absent = DeviceViews.Battery(false, 100, 0, 0, 1, true)
        val region = DeviceViews.Region("US", "US", "local", "DE")
        val sample = Wire.postureTrial(capture(empty, absent, region).data)
        assertEquals(0, sample.levelPlusOne)
        assertFalse(sample.zeroVoltage || sample.zeroTemperature)
        assertEquals(Reading.READING_UNKNOWN, sample.emptySupply)
        assertEquals(Reading.READING_UNKNOWN, sample.localeDiffers)
        assertThrows(IllegalArgumentException::class.java) {
            capture(empty, DeviceViews.Battery(true, 101, 1, 2, 0, null))
        }
    }
}
