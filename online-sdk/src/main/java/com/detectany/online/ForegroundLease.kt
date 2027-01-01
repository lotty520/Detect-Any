package com.detectany.online

import com.detectany.protocol.ObservationV4.*
import java.util.ArrayDeque

/** A single foreground generation. No event objects, typed content, coordinates or timestamps. */
internal class ForegroundLease(private val allowed: () -> Boolean,
    private val subscribe: (Long) -> AutoCloseable) : AutoCloseable {
    private val events = ArrayDeque<String>()
    private var handle: AutoCloseable? = null
    private var generation = 0L
    private var endpointGeneration: Long? = null
    private var ended = false

    private var resumed = false

    @Synchronized fun resume(focused: Boolean = true) {
        if (ended || !allowed()) return
        resumed = true
        focus(focused)
    }

    @Synchronized fun focus(focused: Boolean) {
        if (!resumed || ended) return
        if (!focused) {
            if (handle != null) release()
        } else if (handle == null && allowed()) {
            handle = subscribe(++generation)
        }
    }

    @Synchronized fun pause() {
        resumed = false
        release()
    }

    private fun release() {
        val release = handle
        handle = null
        generation++
        events.clear()
        release?.close()
    }

    @Synchronized fun current(token: Long) = !ended && handle != null && generation == token && allowed()

    // Pin the window at the first permission check. Refocusing cannot revive a pending read.
    @Synchronized fun endpointAllowed(): Boolean {
        if (endpointGeneration == null) endpointGeneration = generation
        return current(checkNotNull(endpointGeneration))
    }

    @Synchronized fun record(token: Long, flags: Int, virtual: Boolean, device: Int, mouseDown: Boolean) {
        if (!current(token)) return
        if (events.size == 200) events.removeFirst()
        events.addLast("$flags,$virtual,$device,$mouseDown")
    }

    @Synchronized fun input(token: Long, devices: List<Pair<Int,String>>?): Reading {
        if (!current(token)) return Reading(State.UNAVAILABLE,emptyList())
        val rows = mutableListOf<Row>()
        val usable = devices != null && devices.size <= 128 && devices.all { it.second.toByteArray().size <= 112 }
        val state = when {
            devices == null -> "unavailable"
            !usable -> "truncated"
            else -> "complete"
        }
        rows.add(Row("devices",state.toByteArray()))
        if (usable) devices.orEmpty().forEach { (id,name) ->
            rows.add(Row("device:$id",name.toByteArray()))
        }
        events.forEachIndexed { index,value -> rows.add(Row("touch:$index",value.toByteArray())) }
        return Reading(if (events.isEmpty() || !usable) State.PARTIAL else State.COMPLETE,rows)
    }

    fun expire(revoke: () -> Unit) {
        synchronized(this) {
            if (ended) return
            close()
        }
        revoke()
    }

    @Synchronized override fun close() {
        if (ended) return
        ended = true
        pause()
    }
}
