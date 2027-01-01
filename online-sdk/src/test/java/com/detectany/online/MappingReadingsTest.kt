package com.detectany.online

import com.detectany.core.nativeplatform.views.MapEntry
import com.detectany.protocol.ObservationV4.State
import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.sdk.InstrumentTargets
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class MappingReadingsTest {
    private fun reader(events: MutableList<String>, endpoint: InstrumentTargets.EndpointReader? = null,
        granted: Boolean = false) = MappingReadings(
        { "/data/app/example/base.apk" to null },
        { events.add("loader"); listOf("/system/lib.so\t4096") },
        { events.add("maps"); listOf(MapEntry(4096,8192,"r-xp","/system/lib.so")) },
        { error("no page addresses") },{ 1 },{ emptyList() },
        { events.add("process"); listOf("1000-2000 r-xp 0 0 1 /system/lib.so") },
        { events.add("threads"); listOf("worker") },endpoint,{ granted })

    @Test fun loaderFirstAndNoHostMeansUnconfigured() {
        val events = mutableListOf<String>()
        val result = reader(events).read {}
        assertEquals(listOf("loader","maps","process","threads","threads"),events)
        assertEquals(State.PARTIAL,result.state)
        assertEquals("unconfigured",result.rows.last().value().decodeToString())
        assertThrows(IOException::class.java) { reader(events).read { throw IOException() } }
    }

    @Test fun cancellationIsNotARecoverablePlatformRead() {
        for (at in 1..2) {
            val events = mutableListOf<String>()
            var checks = 0
            assertThrows(IOException::class.java) {
                reader(events).read { if (++checks == at) throw IOException("cancelled") }
            }
            assertEquals(at,checks)
            assertEquals(if (at == 1) emptyList() else listOf("loader"),events)
        }
    }

    @Test fun boundedSyntheticHostOnlyAfterPermission() {
        val count = AtomicInteger()
        val host = InstrumentTargets.EndpointReader {
            check(it == 300)
            count.incrementAndGet()
            InstrumentTargets.Endpoint(Quality.QUALITY_OK,Transport.TRANSPORT_UPGRADED,12345)
        }
        fun result(granted: Boolean, input: InstrumentTargets.EndpointReader): String {
            val sample = reader(mutableListOf(),input,granted).sample {}
            val text = sample.reading.rows.last().value().decodeToString()
            assertEquals(if (text == "1,3") 12345 else null, sample.matchedPort)
            return text
        }
        assertEquals("2,1",result(false,host))
        assertEquals(0,count.get())
        assertEquals("1,3",result(true,host))
        assertEquals(1,count.get())
        assertEquals("2,1",result(true) { throw java.util.concurrent.TimeoutException() })
        assertThrows(IllegalArgumentException::class.java) {
            InstrumentTargets.Endpoint(Quality.QUALITY_OK,Transport.TRANSPORT_UPGRADED)
        }
        assertThrows(IllegalArgumentException::class.java) {
            InstrumentTargets.Endpoint(Quality.QUALITY_OK,Transport.TRANSPORT_NONE,12345)
        }
    }

    @Test fun preserveUnicodeAcrossStrictRows() {
        val text = "abc😀\u6c49".repeat(260)
        val blocks = textBlocks(text,512)
        assertEquals(text,blocks.joinToString(""))
        assertTrue(blocks.all { it.toByteArray().size <= 512 && it.decodeRoundTrip() == it })
        assertThrows(IOException::class.java) { textBlocks("a\u0000b",512) }
    }

    private fun String.decodeRoundTrip() = toByteArray().decodeToString()
}
