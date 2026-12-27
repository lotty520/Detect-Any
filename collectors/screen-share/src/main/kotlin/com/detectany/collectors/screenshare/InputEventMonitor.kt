package com.detectany.collectors.screenshare

import android.app.Activity
import android.view.MotionEvent
import com.detectany.core.nativeplatform.views.screen.InputView

internal typealias TouchWindow = com.detectany.core.nativeplatform.views.screen.TouchWindow

object InputEventMonitor {
    private val view = InputView(PointerObservation)
    fun resume(activity: Activity) = view.resume(activity)
    fun pause(activity: Activity) = view.pause(activity)
    fun onMotionEvent(event: MotionEvent, activity: Activity? = null) = view.onMotionEvent(event, activity)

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

    fun snapshot(): Snapshot = from(view.snapshot())

    internal fun from(sample: InputView.Snapshot): Snapshot = sample.run {
        Snapshot(total, accessibilityRatio, virtualRatio, syntheticRatio, downIntervalCv, directEvents,
            partialEvents, gestures, directGestures, partialGestures, directDurationMs, partialDurationMs)
    }

    fun reset() = view.reset()
}

internal fun InputView.Snapshot.findings() = InputEventMonitor.from(this).findings()
