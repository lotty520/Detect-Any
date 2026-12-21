package com.detectany.collectors.screenshare

import android.view.MotionEvent

/**
 * Track input timing and event flags. Legitimate accessibility tools can generate synthetic input.
 */
object InputEventMonitor {

    private const val WINDOW_SIZE = 200
    private const val WINDOW_MS = 60_000L

    private data class Window(
        val total: Int = 0,
        val accessibilityInjected: Int = 0,
        val virtualDevice: Int = 0,
        val syntheticId: Int = 0,
        val downTimestamps: LongArray = longArrayOf(),
    )

    @Volatile
    private var window: Window = Window()

    /** Called from the activity on the main thread. */
    fun onMotionEvent(event: MotionEvent) {
        val w = window
        // Use the flag value to support older SDKs.
        val injected = runCatching { (event.flags and 0x40000000) != 0 }.getOrDefault(false)
        val virtual = runCatching { event.device?.isVirtual == true }.getOrDefault(false)
        val synthetic = event.deviceId == 0
        val downs = if (event.actionMasked == MotionEvent.ACTION_DOWN) {
            w.downTimestamps + event.eventTime
        } else {
            w.downTimestamps
        }
        window = w.copy(
            total = w.total + 1,
            accessibilityInjected = w.accessibilityInjected + if (injected) 1 else 0,
            virtualDevice = w.virtualDevice + if (virtual) 1 else 0,
            syntheticId = w.syntheticId + if (synthetic) 1 else 0,
            downTimestamps = downs,
        )
        trim()
    }

    private fun trim() {
        val w = window
        if (w.total > WINDOW_SIZE || (w.downTimestamps.size > 2 &&
                w.downTimestamps.last() - w.downTimestamps.first() > WINDOW_MS)
        ) {
            window = w.copy(
                total = (w.total / 2).coerceAtLeast(1),
                accessibilityInjected = w.accessibilityInjected / 2,
                virtualDevice = w.virtualDevice / 2,
                syntheticId = w.syntheticId / 2,
                downTimestamps = w.downTimestamps.copyOfRange(w.downTimestamps.size / 2, w.downTimestamps.size),
            )
        }
    }

    /** Snapshot consumed by C12. */
    data class Snapshot(
        val total: Int,
        val accessibilityRatio: Float,
        val virtualRatio: Float,
        val syntheticRatio: Float,
        /** Variation of intervals between ACTION_DOWN events. Report as metadata only. */
        val downIntervalCv: Float?,
    )

    fun snapshot(): Snapshot {
        val w = window
        val cv = if (w.downTimestamps.size >= 8) {
            val gaps = ArrayList<Float>(w.downTimestamps.size - 1)
            for (i in 1 until w.downTimestamps.size) gaps.add((w.downTimestamps[i] - w.downTimestamps[i - 1]).toFloat())
            var mean = 0.0
            for (g in gaps) mean += g
            mean /= gaps.size
            if (mean > 0) {
                var varr = 0.0
                for (g in gaps) varr += (g - mean) * (g - mean)
                varr /= gaps.size
                kotlin.math.sqrt(varr).toFloat() / mean.toFloat()
            } else null
        } else null
        return Snapshot(
            total = w.total,
            accessibilityRatio = if (w.total > 0) w.accessibilityInjected.toFloat() / w.total else 0f,
            virtualRatio = if (w.total > 0) w.virtualDevice.toFloat() / w.total else 0f,
            syntheticRatio = if (w.total > 0) w.syntheticId.toFloat() / w.total else 0f,
            downIntervalCv = cv,
        )
    }

    /** Reset state for tests. */
    fun reset() {
        window = Window()
    }
}
