package com.detectany.online

import com.detectany.next.NextFrame
import com.detectany.sources.*
import com.detectany.sources.radio.Radio
import com.detectany.sources.radio.RadioCapture
import com.detectany.protocol.ObservationV4.*
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class PostureReadingsTest {
    @Test fun fixedTableIsLazyAndFailuresDoNotTriggerARetry() {
        var count = 0
        for (tier in OnlineSdk.Tier.values()) {
            val reader = PlatformReadings(tier,fixedPackages = { count++; throw IOException() })
            for (field in listOf(Field.APPLICATION,Field.SERVICE)) {
                assertThrows(IOException::class.java) { reader.read(field) }
            }
            assertEquals(tier.ordinal,count)
            reader.close()
        }
        val bytes = ByteArray(32) { 1 }
        assertThrows(IOException::class.java) { FixedPackages.decode(bytes) }
        assertTrue(bytes.all { it == 0.toByte() })
    }

    private fun sample(slots: List<Int>, level: Int, tier: Int = 2, country: () -> String? = { "" }): SourceFrame.Packet {
        val modem = object : Radio {
            override fun available() = true
            override fun count() = slots.size
            override fun state(index: Int) = slots[index]
            override fun country() = country.invoke()
            override fun network() = "us"
            override fun operatorBlank() = true
        }
        val radio = setOf(Input.TELEPHONY,Input.SLOTS,Input.SIM,Input.NETWORK,Input.OPERATOR)
        return RadioCapture.capture(tier,{true},{modem}) { window ->
            for (key in Input.entries - radio) {
                window.record(key,if (key==Input.LEVEL && level<0) Access.UNKNOWN else Access.AVAILABLE)
            }
            val rows = listOf(Row("sources","HTTP,LINK".toByteArray()), Row("zone","GB".toByteArray()),
                Row("level",level.toString().toByteArray()),Row("voltage","0".toByteArray()),
                Row("process","sample".toByteArray()))
            val posture = Reading(if (level<0) State.PARTIAL else State.COMPLETE,rows)
            NextFrame.Frame(mapOf(Field.POSTURE to posture),null,null)
        }
    }

    @Test fun readyAndLoadedShareOneSubscriptionReadPerRound() {
        for (tier in 2..3) for (slots in listOf(listOf(5), listOf(10), listOf(1,5), listOf(5,5), listOf(5,10))) {
            var calls = 0
            val packet = sample(slots,60,tier) { calls++; "ca" }
            val fields = packet.frame.readings.getValue(Field.POSTURE).rows.associate { it.key() to it.value().decodeToString() }
            assertEquals(1,calls)
            assertEquals(slots.joinToString(","),fields["slots"])
            assertEquals("ca",fields["sim"])
            assertEquals("us",fields["network"])
            assertEquals("true",fields["operatorBlank"])
            for (input in listOf(Input.SIM,Input.NETWORK,Input.OPERATOR))
                assertEquals(Access.AVAILABLE,packet.access[input])
        }
    }

    @Test fun restrictedReadyAndMissingSlotsAreDistinct() {
        val denied = sample(listOf(5),60) { throw SecurityException() }
        assertEquals(Access.RESTRICTED,denied.access[Input.SIM])
        assertEquals(Access.AVAILABLE,denied.access[Input.NETWORK])
        assertFalse(denied.frame.readings.getValue(Field.POSTURE).rows.any { it.key()=="sim" })
        for ((slots,status) in listOf(listOf(1,1) to Access.SKIPPED, listOf(0,1) to Access.UNKNOWN)) {
            val packet = sample(slots,60) { error("Unexpected country read") }
            for (key in listOf(Input.SIM,Input.NETWORK,Input.OPERATOR)) assertEquals(status,packet.access[key])
        }
    }

    @Test fun unknownSlotsOrBatteryCannotDeclareComplete() {
        fun read(slots: List<Int>, level: Int) = sample(slots,level).frame.readings.getValue(Field.POSTURE)
        assertEquals(State.COMPLETE,read(listOf(1),60).state)
        for (item in listOf(read(emptyList(),60),read(listOf(1,0),60),read(listOf(1),-1))) {
            assertEquals(State.PARTIAL,item.state)
            assertTrue(item.rows.any { it.key() == "slots" })
            assertTrue(item.rows.any { it.key() == "level" })
        }
    }

    @Test fun partialAndBlankAreDistinct() {
        val missing = sample(listOf(10,1),60) { throw SecurityException() }
        assertEquals(Access.RESTRICTED,missing.access[Input.SIM])
        assertEquals(State.PARTIAL,missing.frame.readings.getValue(Field.POSTURE).state)
        assertFalse(missing.frame.readings.getValue(Field.POSTURE).rows.any { it.key()=="sim" })
        val present = sample(listOf(10,1),60)
        assertEquals(Access.AVAILABLE,present.access[Input.SIM])
        val sample = present.frame.readings.getValue(Field.POSTURE)
        val values = sample.rows.associate { it.key() to it.value().decodeToString() }
        assertEquals(State.COMPLETE,sample.state)
        assertEquals("HTTP,LINK",values["sources"])
        assertEquals("sample",values["process"])
        assertEquals("-",values["sim"])
        assertEquals("10,1",values["slots"])
        assertEquals("0",values["voltage"])
        assertEquals("GB",values["zone"])
        assertFalse(values.containsKey("id"))
        val quick = PlatformReadings(OnlineSdk.Tier.L1)
        assertThrows(IOException::class.java) { quick.read(Field.POSTURE) }
    }
}
