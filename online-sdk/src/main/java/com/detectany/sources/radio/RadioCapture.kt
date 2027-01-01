package com.detectany.sources.radio

import com.detectany.next.NextFrame
import com.detectany.protocol.ObservationV4.*
import com.detectany.sources.Access
import com.detectany.sources.Input
import com.detectany.sources.Input.*
import com.detectany.sources.ReadWindow
import com.detectany.sources.SourceFrame
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CancellationException

/** Only the five fixed telephony inputs used by the posture encoder. */
internal interface Radio {
    fun available(): Boolean
    fun count(): Int
    fun state(index: Int): Int
    fun country(): String?
    fun network(): String?
    fun operatorBlank(): Boolean?
}

internal object RadioCapture {
    private const val READY = 5
    private const val LOADED = 10
    private val keys = setOf(TELEPHONY, SLOTS, SIM, NETWORK, OPERATOR)
    private val beforeRadio = setOf(VPN.key, OWNER.key, SOURCES.key)

    // A literal "-" from a platform call must not collide with the wire encoding of blank.
    private fun countryValue(read: () -> String?): String? = platform(read)?.takeIf { value ->
        value.isEmpty() || (value.length == 2 && value.all { it in 'a'..'z' || it in 'A'..'Z' })
    }

    /** The host supplies only the other inputs. A second source of telephony fields is invalid. */
    fun capture(level: Int, allowed: () -> Boolean, open: () -> Radio?,
                assemble: (ReadWindow) -> NextFrame.Frame): SourceFrame.Packet {
        require(level == 2 || level == 3)
        val window = ReadWindow(allowed)
        fun checkpoint() {
            if (!allowed() || Thread.currentThread().isInterrupted) throw CancellationException()
        }
        var modem: Radio? = null
        val available = window.read(TELEPHONY) {
            modem = platform(open)
            checkpoint()
            modem?.let { platform(it::available) }
        }
        val slots = mutableListOf<Int>()
        val slotStatus = when (available) {
            false -> Access.SKIPPED
            null -> Access.UNKNOWN
            true -> readSlots(checkNotNull(modem), slots, ::checkpoint)
        }
        window.record(SLOTS, slotStatus)
        val rows = mutableListOf<Row>()
        fun put(key: Input, text: String?) {
            if (text != null) rows.add(Row(key.key, text.encodeToByteArray()))
        }
        put(TELEPHONY, available?.toString())
        if (available == true) put(SLOTS, slots.joinToString(",").ifEmpty { "-" })
        if (slots.any { it == READY || it == LOADED }) {
            val source = checkNotNull(modem)
            val country = window.read(SIM) { countryValue(source::country) }
            val blank = window.read(OPERATOR) { platform(source::operatorBlank) }
            val network = window.read(NETWORK) { countryValue(source::network) }
            put(SIM, country?.ifEmpty { "-" })
            put(NETWORK, network?.ifEmpty { "-" })
            put(OPERATOR, blank?.toString())
        } else {
            val omitted = if (available == false || slotStatus == Access.AVAILABLE) Access.SKIPPED else Access.UNKNOWN
            for (key in listOf(SIM, NETWORK, OPERATOR)) window.record(key, omitted)
        }
        checkpoint()
        val frame = assemble(window)
        val access = window.finish()
        val base = frame.readings.getValue(Field.POSTURE)
        require(base.rows.none { row -> keys.any { it.key == row.key() } })
        // Preserve the existing canonical order between network and region, even for partial input.
        val prefix = base.rows.takeWhile { it.key() in beforeRadio }
        val combined = prefix + rows + base.rows.drop(prefix.size)
        val complete = base.state == State.COMPLETE && keys.all {
            access[it] == Access.AVAILABLE || access[it] == Access.SKIPPED
        }
        val state = when {
            combined.isEmpty() -> base.state
            complete -> State.COMPLETE
            else -> State.PARTIAL
        }
        val readings = frame.readings + (Field.POSTURE to Reading(state, combined))
        return SourceFrame.captured(NextFrame.Frame(readings, frame.matchedPort, frame.timing), access)
    }

    private fun <T> platform(read: () -> T?): T? = try {
        read()
    } catch (e: CancellationException) {
        throw e
    } catch (_: UnsupportedOperationException) {
        throw IOException("Unavailable platform call")
    } catch (_: IllegalStateException) {
        null
    }

    private fun readSlots(radio: Radio, values: MutableList<Int>, checkpoint: () -> Unit): Access {
        val incomplete = mutableSetOf<Access>()
        fun lookup(read: () -> Int): Int {
            checkpoint()
            val result = try {
                platform(read) ?: 0
            } catch (e: InterruptedIOException) {
                throw e
            } catch (_: SecurityException) {
                incomplete.add(Access.RESTRICTED)
                return 0
            } catch (_: IOException) {
                incomplete.add(Access.UNAVAILABLE)
                return 0
            }
            if (result == 0) incomplete.add(Access.UNKNOWN)
            return result
        }
        val count = lookup(radio::count)
        if (count !in 0..64) return Access.UNAVAILABLE
        repeat(count) { slot ->
            values.add(lookup { radio.state(slot).takeIf { it in 0..255 } ?: 0 })
        }
        return when {
            incomplete.isEmpty() -> Access.AVAILABLE
            values.any { it != 0 } -> Access.PARTIAL
            else -> incomplete.singleOrNull() ?: Access.UNKNOWN
        }
    }
}
