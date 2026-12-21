package com.detectany.collectors.screenshare

import java.util.concurrent.Executor

/**
 * Share system recording observations between activity callbacks and the scanner.
 */
object ScreenRecordingMonitor {

    /** Last reported visibility in recordings. Null means no observation. */
    @Volatile
    var stateVisible: Boolean? = null
        private set

    /** Timestamp of the last transition on the elapsed realtime clock. */
    @Volatile
    var lastChangedAtMs: Long = 0L
        private set

    fun update(visible: Boolean) {
        stateVisible = visible
        lastChangedAtMs = android.os.SystemClock.elapsedRealtime()
    }

    /** Reset state for tests. */
    fun reset() {
        stateVisible = null
        lastChangedAtMs = 0L
    }

    /**
     * Register during activity start and degrade quietly if unsupported.
     */
    fun register(activity: android.app.Activity, executor: Executor): AutoCloseable? {
        if (android.os.Build.VERSION.SDK_INT < 35) return null
        return runCatching {
            val cb = java.util.function.Consumer<Int> { state ->
                update(state == android.view.WindowManager.SCREEN_RECORDING_STATE_VISIBLE)
            }
            activity.windowManager.addScreenRecordingCallback(executor, cb)
            AutoCloseable { runCatching { activity.windowManager.removeScreenRecordingCallback(cb) } }
        }.getOrNull()
    }
}
