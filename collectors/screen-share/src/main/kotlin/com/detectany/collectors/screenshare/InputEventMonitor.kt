package com.detectany.collectors.screenshare

import android.os.Build
import android.os.SystemClock
import android.view.MotionEvent

/** Only copy scalar observations. MotionEvent is recycled after dispatch. */
object InputEventMonitor {
    private val window = TouchWindow()

    fun resume(activity: android.app.Activity) = PointerObservation.resume(activity)
    fun pause(activity: android.app.Activity) = PointerObservation.pause(activity)

    fun onMotionEvent(event: MotionEvent, activity: android.app.Activity? = null) {
        PointerObservation.record(activity, event)
        window.record(
            event.eventTime, event.downTime, event.actionMasked == MotionEvent.ACTION_DOWN,
            event.flags, Build.VERSION.SDK_INT,
            virtual = runCatching { event.device?.isVirtual == true }.getOrDefault(false),
            synthetic = event.deviceId == 0,
        )
    }

    data class Snapshot(
        val total: Int,
        val accessibilityRatio: Float,
        val virtualRatio: Float,
        val syntheticRatio: Float,
        val downIntervalCv: Float?,
        val directEvents: Int,
        val partialEvents: Int,
        val gestures: Int,
        val directGestures: Int,
        val partialGestures: Int,
        val directDurationMs: Long,
        val partialDurationMs: Long,
    )

    fun snapshot(): Snapshot = window.snapshot(SystemClock.uptimeMillis())

    fun reset() = window.reset()
}

internal class TouchWindow {
    private enum class Obscuration { NONE, DIRECT, PARTIAL }

    private companion object {
        const val MAX_EVENTS = 200
        const val MAX_AGE_MS = 60_000L
    }

    private data class Sample(
        val time: Long,
        val downTime: Long,
        val down: Boolean,
        val accessibility: Boolean,
        val virtual: Boolean,
        val synthetic: Boolean,
        val obscuration: Obscuration,
    )

    private val samples = ArrayDeque<Sample>(MAX_EVENTS)

    @Synchronized
    fun record(
        time: Long, downTime: Long, down: Boolean, flags: Int, sdk: Int,
        virtual: Boolean, synthetic: Boolean,
    ) {
        val obscuration = when {
            flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED != 0 -> Obscuration.DIRECT
            sdk >= 29 && flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0 -> Obscuration.PARTIAL
            else -> Obscuration.NONE
        }
        // AOSP IInputConstants.INPUT_EVENT_FLAG_IS_ACCESSIBILITY_EVENT is hidden.
        // 0x40000000 targets accessibility focus and says nothing about event origin.
        if (samples.size == MAX_EVENTS) samples.removeFirst()
        samples.addLast(Sample(time, downTime, down, flags and 0x800 != 0, virtual, synthetic, obscuration))
    }

    fun snapshot(now: Long): InputEventMonitor.Snapshot {
        val events = synchronized(this) { samples.filter { now - it.time in 0L..MAX_AGE_MS } }
        val direct = Observations()
        val partial = Observations()
        var gestures = 0
        for ((index, event) in events.withIndex()) {
            val previous = events.getOrNull(index - 1)
            // A sliding window can begin partway through a gesture.
            val start = previous == null || event.down || event.downTime != previous.downTime
            if (start) gestures++
            val observed = when (event.obscuration) {
                Obscuration.DIRECT -> direct
                Obscuration.PARTIAL -> partial
                Obscuration.NONE -> continue
            }
            observed.events++
            if (observed.lastGesture != gestures) {
                observed.gestures++
                observed.lastGesture = gestures
            }
            if (!start && previous != null && previous.obscuration == event.obscuration) {
                observed.durationMs += (event.time - previous.time).coerceAtLeast(0)
            }
        }
        fun ratio(count: Int) = count.toFloat() / events.size.coerceAtLeast(1)
        val downs = events.filter { it.down }.map { it.time }
        val cv = if (downs.size >= 8) {
            val gaps = downs.zipWithNext { a, b -> (b - a).toDouble() }
            val mean = gaps.average()
            if (mean > 0) {
                val variance = gaps.sumOf { (it - mean) * (it - mean) } / gaps.size
                (kotlin.math.sqrt(variance) / mean).toFloat()
            } else null
        } else null
        return InputEventMonitor.Snapshot(
            total = events.size,
            accessibilityRatio = ratio(events.count { it.accessibility }),
            virtualRatio = ratio(events.count { it.virtual }),
            syntheticRatio = ratio(events.count { it.synthetic }),
            downIntervalCv = cv,
            directEvents = direct.events,
            partialEvents = partial.events,
            gestures = gestures,
            directGestures = direct.gestures,
            partialGestures = partial.gestures,
            directDurationMs = direct.durationMs,
            partialDurationMs = partial.durationMs,
        )
    }

    private class Observations {
        var events = 0
        var gestures = 0
        var lastGesture = 0
        var durationMs = 0L
    }

    @Synchronized
    fun reset() = samples.clear()
}
