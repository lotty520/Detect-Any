package com.detectany.core.nativeplatform.views.screen

import android.app.Activity
import android.hardware.input.InputManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import java.util.WeakHashMap

/** Observation only. No identifiers or events are exported. Changes invalidate the whole window. */
class PointerWindow {
    private data class Sample(val time: Long, val pointer: Int?)
    private val events = ArrayDeque<Sample>()
    private var since: Long? = null
    private var epoch = 0L

    @Synchronized fun reset(now: Long?) {
        events.clear()
        since = now
        epoch++
    }

    @Synchronized fun record(time: Long, pointer: Int?) {
        val start = since ?: return
        if (time <= start || events.lastOrNull()?.let { it.time > time } == true) {
            reset(maxOf(start, events.lastOrNull()?.time ?: time))
            return
        }
        if (events.size == 200) events.removeFirst()
        events.addLast(Sample(time, pointer?.takeIf { it > 0 }))
    }

    @Synchronized fun generation() = epoch

    @Synchronized fun state(now: Long, token: Long, devices: List<Int>): String {
        if (since == null || token != epoch || devices.size > 1) return "UNKNOWN"
        val current = events.filter { now - it.time in 0L..60_000L }
        if (current.isEmpty()) return "INSUFFICIENT"
        val unique = devices.singleOrNull()
        return if (unique != null && current.any { it.pointer == unique }) "CANDIDATE" else "NONE"
    }
}

class PointerView(private val matchesTool: (String?) -> Boolean) {
    companion object {
        const val MAX_DEVICES = 128
        fun deviceLimitExceeded(size: Int) = size > MAX_DEVICES
    }
    private val window = PointerWindow()
    private val owners = WeakHashMap<Activity, Unit>()
    private var listener: InputManager.InputDeviceListener? = null
    private var manager: InputManager? = null

    fun resume(activity: Activity) {
        owners[activity] = Unit
        refresh()
    }

    fun pause(activity: Activity) {
        owners.remove(activity)
        refresh()
    }

    private fun refresh() {
        val old = listener
        listener = null
        window.reset(null)
        if (old != null) runCatching { manager?.unregisterInputDeviceListener(old) }
        manager = null
        val owner = owners.keys.singleOrNull() ?: return
        val input = runCatching { owner.applicationContext.getSystemService(InputManager::class.java) }.getOrNull() ?: return
        val changes = object : InputManager.InputDeviceListener {
            private fun invalidate() {
                if (listener === this) window.reset(SystemClock.uptimeMillis())
            }
            override fun onInputDeviceAdded(deviceId: Int) = invalidate()
            override fun onInputDeviceRemoved(deviceId: Int) = invalidate()
            override fun onInputDeviceChanged(deviceId: Int) = invalidate()
        }
        try {
            input.registerInputDeviceListener(changes, Handler(Looper.getMainLooper()))
            manager = input
            listener = changes
            window.reset(SystemClock.uptimeMillis())
        } catch (_: RuntimeException) {
            window.reset(null)
        }
    }

    private fun matches(device: InputDevice) = device.id > 0 && device.supportsSource(InputDevice.SOURCE_MOUSE) &&
        matchesTool(device.name)

    fun record(activity: Activity?, event: MotionEvent) {
        if (activity == null || listener == null || owners.keys.singleOrNull() !== activity) return
        val pointer = if (event.actionMasked == MotionEvent.ACTION_DOWN && event.isFromSource(InputDevice.SOURCE_MOUSE)) {
            runCatching { event.device?.takeIf { it.id == event.deviceId && matches(it) }?.id }.getOrNull()
        } else null
        window.record(event.eventTime, pointer)
    }

    fun sample(input: InputManager): Map<String, String> {
        val token = window.generation()
        val ids = input.inputDeviceIds
        if (deviceLimitExceeded(ids.size)) return mapOf("screen.input" to "TRUNCATED", "screen.pointer" to "TRUNCATED")
        val devices = ids.map { input.getInputDevice(it) ?: return mapOf(
            "screen.input" to "UNKNOWN", "screen.pointer" to "UNKNOWN",
        ) }
        val pointers = devices.filter(::matches).map { it.id }
        val state = window.state(SystemClock.uptimeMillis(), token, pointers)
        return mapOf(
            "screen.input" to if (devices.any { matchesTool(it.name) }) "PRESENT" else "NONE",
            "screen.pointer" to state,
        )
    }
}
