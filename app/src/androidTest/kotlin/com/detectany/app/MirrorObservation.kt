package com.detectany.app

import android.hardware.display.DisplayManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.Display

/** Single-use observer. Has no Activity reference and never participates in scoring. */
internal class MirrorObservation(
    private val clock: () -> Long = SystemClock::elapsedRealtime,
) : DisplayManager.DisplayListener, AutoCloseable {
    private val handler = Handler(Looper.getMainLooper())
    private val expire = Runnable { interrupt() }
    private val counts = IntArray(6)
    private var total = 0
    private var start = -1L
    private var previous = -1L
    private var release: (() -> Unit)? = null
    private var status = "UNAVAILABLE"
    private var closed = false
    var downs = 0
        private set
    var keys = 0
        private set

    fun start(manager: DisplayManager) = attach(
        { manager.registerDisplayListener(this, handler) },
        { manager.unregisterDisplayListener(this) },
    )

    @Synchronized fun attach(register: () -> Unit, unregister: () -> Unit) {
        check(start < 0 && !closed)
        start = clock()
        previous = start
        release = unregister
        try {
            register()
            status = "OK"
            if (!handler.postDelayed(expire, 45_000)) interrupt()
        } catch (_: RuntimeException) {
            status = "UNAVAILABLE"
            close()
        }
    }

    private fun valid(): Boolean {
        if (closed || status != "OK") return false
        val now = clock()
        if (now < previous || now - start >= 45_000) {
            interrupt()
            return false
        }
        previous = now
        return true
    }

    @Synchronized private fun record(display: Int, kind: Int) {
        if (!valid()) return
        if (total == 128) {
            status = "TRUNCATED"
            close()
            return
        }
        counts[(if (display == Display.DEFAULT_DISPLAY) 0 else 3) + kind]++
        total++
    }

    override fun onDisplayAdded(id: Int) = record(id, 0)
    override fun onDisplayRemoved(id: Int) = record(id, 1)
    override fun onDisplayChanged(id: Int) = record(id, 2)

    @Synchronized fun press(key: Boolean) {
        if (!valid()) return
        if (downs + keys >= 128) {
            status = "TRUNCATED"
            close()
        } else if (key) keys++ else downs++
    }

    @Synchronized fun snapshot(): String {
        valid()
        return "watch=$status counts=${counts.joinToString(",")} downs=$downs keys=$keys"
    }

    @Synchronized fun interrupt() {
        if (!closed && status == "OK") status = "INTERRUPTED"
        close()
    }

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        handler.removeCallbacks(expire)
        val cleanup = release
        release = null
        try {
            cleanup?.invoke()
        } catch (_: RuntimeException) {
            status = "UNAVAILABLE"
        }
    }
}

internal fun projectionState(lines: Sequence<String>): String {
    var idle = false
    for (line in lines) {
        if ("TYPE_SCREEN_CAPTURE" in line) return "active"
        if (line.trim() == "null") idle = true
    }
    return if (idle) "idle" else "unknown"
}
