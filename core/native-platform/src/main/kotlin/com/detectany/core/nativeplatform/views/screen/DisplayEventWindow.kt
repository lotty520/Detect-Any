package com.detectany.core.nativeplatform.views.screen

import java.util.ArrayDeque

/** One foreground registration. Retains neither display identities nor screen contents. */
class DisplayEventWindow(private val now: () -> Long) {
    enum class Kind { ADDED, REMOVED, CHANGED }
    private data class Event(val time: Long, val kind: Kind)

    private val events = ArrayDeque<Event>()
    private var droppedAt: Long? = null

    private fun expire(time: Long) {
        while (events.isNotEmpty() && time - events.first.time >= WINDOW_MS) events.removeFirst()
    }

    @Synchronized
    fun record(kind: Kind) {
        val time = now()
        expire(time)
        if (events.size == CAPACITY) droppedAt = events.removeFirst().time
        events.addLast(Event(time, kind))
    }

    @Synchronized
    fun snapshot(): Map<String, String> {
        val time = now()
        expire(time)
        if (droppedAt?.let { time - it < WINDOW_MS } == true) {
            return mapOf(STATE to "TRUNCATED")
        }
        return mapOf(
            STATE to "ACTIVE",
            "screen.displayAdded" to events.count { it.kind == Kind.ADDED }.toString(),
            "screen.displayRemoved" to events.count { it.kind == Kind.REMOVED }.toString(),
            "screen.displayChanged" to events.count { it.kind == Kind.CHANGED }.toString(),
        )
    }

    companion object {
        const val STATE = "screen.displayEvents"
        private const val CAPACITY = 128
        private const val WINDOW_MS = 60_000L
    }
}
