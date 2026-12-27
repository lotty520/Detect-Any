package com.detectany.collectors.screenshare

import android.app.Activity
import com.detectany.core.nativeplatform.views.screen.RecordingView
import java.util.concurrent.Executor

internal typealias RecordingState = com.detectany.core.nativeplatform.views.screen.RecordingState
internal typealias RecordingSnapshot = com.detectany.core.nativeplatform.views.screen.RecordingSnapshot
internal typealias RecordingSessions = com.detectany.core.nativeplatform.views.screen.RecordingSessions

object ScreenRecordingMonitor {
    internal fun snapshot(api: Int) = RecordingView.snapshot(api)
    fun register(activity: Activity, executor: Executor) = RecordingView.register(activity, executor)
}
