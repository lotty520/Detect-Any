package com.detectany.online

import com.detectany.core.nativeplatform.PathState
import com.detectany.core.nativeplatform.views.BehaviorViews
import com.detectany.core.nativeplatform.views.IntegrityViews
import com.detectany.protocol.ObservationV4.*
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class RuntimeReadingsTest {
    @Test fun endpointApiBoundaryAndFailureKeepFiles() {
        val table = "head\n0 1 2 3 4 5 6 @demo\n0 1 2 3 4 5 6 /other"
        for (api in listOf(24,28,29,35)) {
            val reading = EndpointReadings(api, { check(api <= 28); table.reader().buffered() },
                { PathState.ABSENT }).read()
            assertEquals(2,reading.rows.count { it.key().startsWith("file:") })
            if (api <= 28) {
                assertEquals(State.COMPLETE,reading.state)
                assertEquals("@demo\n/other",reading.rows.last().value().decodeToString())
            } else {
                assertEquals(State.PARTIAL,reading.state)
                assertEquals(3,reading.rows.size)
            }
        }
        for (source in listOf<() -> java.io.BufferedReader>({ throw SecurityException() },
            { "".reader().buffered() }, { "   \n".reader().buffered() },
            { ("header\n" + "x".repeat(4097)).reader().buffered() },
            { ("header\n" + "a\n".repeat(8193)).reader().buffered() })) {
            val blocked = EndpointReadings(28,source,{ throw SecurityException() }).read()
            assertEquals(State.PARTIAL,blocked.state)
            assertEquals(3,blocked.rows.size)
        }
    }

    @Test fun missingEntriesAndBounds() {
        val row = IntegrityViews.Entry(0,0,ByteArray(32),ByteArray(32))
        val slot = IntegrityViews.Import(1,IntegrityViews.Target.NO_REFERENCE)
        val result = integrityRows(sequenceOf(row),true,sequenceOf(slot))
        assertEquals(State.PARTIAL,result.state)
        assertEquals("1",result.rows[1].value().decodeToString())
        assertThrows(IOException::class.java) { integrityRows(sequenceOf(row,row),true,emptySequence()) }
        assertThrows(IOException::class.java) { integrityRows(emptySequence(),true,generateSequence { slot }) }
    }

    @Test fun optionalCallNeverRunsOnUnknownAbiOrWithoutGuard() {
        for (abi in listOf("arm64-v8a","armeabi-v7a","unknown")) for (allow in listOf(true,false)) {
            var invocations = 0
            var controls = 0
            val reading = behaviorRows(abi,{ arrayOf("snapshot","unmatched") },
                { check(abi == "arm64-v8a"); allow },
                { invocations++; longArrayOf(11,0,99) },{ longArrayOf(-22,0) },
                { controls++; longArrayOf(-1,22) },{ -1 },{ BehaviorViews.Comparison.UNAVAILABLE })
            assertEquals(if (abi == "arm64-v8a" && allow) 1 else 0,invocations)
            assertEquals(1,controls)
            val raw = reading.rows.associate { it.key() to it.value().decodeToString() }
            assertEquals("unmatched",raw["row:1"])
            assertEquals(if (invocations == 1) "11,0" else null,raw["reply"])
            assertEquals("-1,22",raw["control"])
            assertFalse(raw.containsKey("label:0"))
        }
        assertThrows(IOException::class.java) {
            behaviorRows("unknown",{ Array(34) { "row" } },{ false },{ error("unexpected") },
                { error("unexpected") },{ error("unexpected") },{ -1 },{ BehaviorViews.Comparison.SAME })
        }
    }
}
