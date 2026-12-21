package com.detectany.collectors.screenshare

import android.app.Activity
import android.os.Build
import android.view.Display

/**
 * Track the activity display on resume so the collector can distinguish the local screen.
 */
object SelfDisplayTracker {

    @Volatile
    var displayId: Int = Display.DEFAULT_DISPLAY
        private set

    fun update(activity: Activity) {
        displayId = if (Build.VERSION.SDK_INT >= 30) {
            runCatching { activity.display?.displayId ?: Display.DEFAULT_DISPLAY }.getOrDefault(Display.DEFAULT_DISPLAY)
        } else {
            runCatching {
                @Suppress("DEPRECATION")
                activity.windowManager.defaultDisplay.displayId
            }.getOrDefault(Display.DEFAULT_DISPLAY)
        }
    }
}
