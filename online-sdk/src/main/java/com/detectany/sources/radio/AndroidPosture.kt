package com.detectany.sources.radio

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import com.detectany.next.NextFrame
import com.detectany.protocol.ObservationV4.*
import com.detectany.sources.*
import com.detectany.sources.Input.*
import java.io.File
import java.util.Locale
import java.util.concurrent.CancellationException

/** All callbacks are bound by the private host. No parameter is supplied by the network. */
object AndroidPosture {
    @JvmStatic fun capture(context: Context, level: Int, allowed: () -> Boolean, frame: NextFrame.Frame,
                           process: () -> String?, runtime: () -> String?): SourceFrame.Packet =
        collect(context,level,allowed,frame,process,runtime,
            { android.icu.util.TimeZone.getRegion(java.util.TimeZone.getDefault().id) },
            { Locale.getDefault().country }, { File("/sys/class/power_supply").list()?.isEmpty() },
            System::getProperty)

    @Suppress("DEPRECATION")
    internal fun collect(context: Context, level: Int, allowed: () -> Boolean, frame: NextFrame.Frame,
                         process: () -> String?, runtime: () -> String?, zone: () -> String?,
                         locale: () -> String?, supply: () -> Boolean?,
                         property: (String) -> String?): SourceFrame.Packet {
        require(level in 2..3 && Field.POSTURE !in frame.readings)
        val mapping = frame.readings.getValue(Field.MAPPING)
        val phone = RoundPhone(context, allowed)
        val checkpoint: () -> Unit = {
            if (!allowed() || Thread.currentThread().isInterrupted) throw CancellationException()
        }
        return RadioCapture.capture(level, allowed, phone::open) { window ->
            val rows = mutableListOf<Row>()
            var complete = true
            fun add(input: Input, value: PlatformValue<*>, missing: String? = null) {
                window.record(input, value.state)
                if (value.state != Access.AVAILABLE && value.state != Access.SKIPPED) complete = false
                val text = value.value?.toString() ?: missing ?: return
                val bytes = text.encodeToByteArray(throwOnInvalidSequence=true)
                require(bytes.size in 1..Field.POSTURE.maxBytes && 0.toByte() !in bytes)
                rows.add(Row(input.key, bytes))
            }
            val network = NetworkSnapshot.read(context, checkpoint, property)
            add(VPN, network.vpn)
            add(OWNER, network.owner)
            add(SOURCES, network.sources)

            val unknown = PlatformValue(Access.UNKNOWN, null)
            val skipped = PlatformValue(Access.SKIPPED, null)
            fun code(read: () -> String?) = observe(checkpoint) {
                read()?.takeIf { s -> s.length==2 && s.all { it in 'A'..'Z' || it in 'a'..'z' } }?.uppercase()
            }
            val country = code { phone.regionCountry.get() }
            val area = if (country.value != null) code(zone) else unknown
            add(COUNTRY, country)
            add(ZONE, area)
            when {
                area.value == null -> add(LOCALE, unknown)
                area.value == country.value -> add(LOCALE, skipped, "-")
                else -> add(LOCALE, code(locale), "-")
            }

            // A missing or incorrectly typed extra is not Android's default value.
            val extras = observe(checkpoint) {
                context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))?.extras
            }
            val present = observe(checkpoint) { extras.get()?.get(BatteryManager.EXTRA_PRESENT) as? Boolean }
            add(PRESENT, present)
            if (present.value == true) {
                fun number(name: String) = observe(checkpoint) { extras.value?.get(name) as? Int }
                val levelValue = number(BatteryManager.EXTRA_LEVEL)
                add(LEVEL, if (levelValue.value != null && levelValue.value !in 0..100) unknown else levelValue, "-1")
                add(VOLTAGE, number(BatteryManager.EXTRA_VOLTAGE), "-1")
                add(TEMPERATURE, number(BatteryManager.EXTRA_TEMPERATURE), "-1")
                add(SUPPLY, observe(checkpoint, supply))
            } else {
                for (key in listOf(LEVEL,VOLTAGE,TEMPERATURE,SUPPLY))
                    add(key, if (present.value == false) skipped else unknown)
            }

            // The fixed prefix can split a UTF-16 pair. Never send replacement bytes or read more.
            fun bounded(text: String?): String? {
                if (text == null || text.length !in 1..Field.POSTURE.maxBytes || '\u0000' in text) return null
                return try {
                    text.takeIf { it.encodeToByteArray(throwOnInvalidSequence=true).size <= Field.POSTURE.maxBytes }
                } catch (_: java.nio.charset.CharacterCodingException) {
                    null
                }
            }
            add(PROCESS, observe(checkpoint) { bounded(process()?.take(6)) })
            add(RUNTIME, observe(checkpoint) { bounded(runtime()) })
            val threadState = threadStatus(mapping, checkpoint)
            window.record(THREADS, threadState)
            val state = if (complete) State.COMPLETE else State.PARTIAL
            val values = frame.readings.toMutableMap()
            values[Field.POSTURE] = Reading(state,rows)
            if (threadState != Access.AVAILABLE && mapping.state == State.COMPLETE) {
                values[Field.MAPPING] = if (mapping.rows.isEmpty()) Reading(State.UNAVAILABLE,emptyList())
                    else Reading(State.PARTIAL,mapping.rows)
            }
            NextFrame.Frame(values, frame.matchedPort, frame.timing)
        }
    }

    /** Inspect framing and empty entries only. No second list or endpoint result can fill a gap. */
    private fun threadStatus(mapping: Reading, check: () -> Unit): Access {
        if (mapping.state == State.RESTRICTED) return Access.RESTRICTED
        if (mapping.state == State.UNAVAILABLE) return Access.UNAVAILABLE
        val text = StringBuilder()
        var index = 0
        for (row in mapping.rows) {
            if (!row.key().startsWith("threads0:")) continue
            check()
            require(row.key()=="threads0:"+index++)
            text.append(row.value().decodeToString(throwOnInvalidSequence=true))
            require(text.length <= 1024*1024)
        }
        var start = 0
        var present = 0
        var total = 0
        while (start < text.length) {
            check()
            val split = text.indexOf(":",start)
            require(split-start in 1..5 && ++total <= 16384)
            val count = text.substring(start,split).toInt()
            val end = split+1+count
            require(count in 0..16384 && end <= text.length)
            if (text.substring(split+1,end).isNotBlank()) present++
            start = end
        }
        return when {
            present==0 -> Access.UNKNOWN
            present<total -> Access.PARTIAL
            else -> Access.AVAILABLE
        }
    }
}
