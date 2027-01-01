package com.detectany.online

import com.detectany.protocol.ObservationV4.State
import org.junit.Assert.*
import org.junit.Test

class EnvironmentReadingsTest {
    @Test fun sensorFailuresDoNotEraseIndependentEnvironmentInputs() {
        for (denied in listOf("gyro","timing","names")) {
            val source = EnvironmentReadings {}
            source.sensors({ true }, { if (denied == "gyro") throw SecurityException() else true },
                { false }, { if (denied == "names") throw SecurityException() else "example" }, {
                    if (denied == "gyro") error("Incomplete sensor tuple")
                    if (denied == "timing") throw SecurityException()
                    null
                })
            val result = source.fixed({ "absent" },{ "fixture" })
            val keys = result.rows.map { it.key() }
            assertEquals(State.PARTIAL,result.state)
            assertTrue("accelerometer" in keys && "telephony" in keys)
            assertEquals(denied != "gyro","gyroscope" in keys)
            assertEquals(denied != "names","sensors:0" in keys)
            assertFalse("samples" in keys)
            assertEquals(7,keys.count { it.startsWith("file:") })
            assertEquals(3,keys.count { it.startsWith("property:") })
        }
    }

    @Test fun independentReadsPreserveUnknownRestrictedAndRawValues() {
        var paths = 0
        var properties = 0
        val reading = EnvironmentReadings {}.fixed({
            if (++paths == 1) throw SecurityException()
            "absent"
        },{
            when (++properties) {
                1 -> "sample"
                2 -> null
                else -> throw SecurityException()
            }
        })
        assertEquals(7,paths)
        assertEquals(3,properties)
        assertEquals(State.PARTIAL,reading.state)
        assertEquals(10,reading.rows.map { it.key() }.distinct().size)
        assertEquals(listOf("value:sample","unknown","restricted"),
            reading.rows.takeLast(3).map { it.value().decodeToString() })
    }
}
