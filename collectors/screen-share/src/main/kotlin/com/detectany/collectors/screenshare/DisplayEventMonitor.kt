package com.detectany.collectors.screenshare

import android.app.Application
import com.detectany.core.nativeplatform.views.screen.DisplayHistory

/** Main-thread, process-local subscription. Close on the main thread. */
object DisplayEventMonitor {
    @JvmStatic fun install(application: Application) = DisplayHistory.install(application)
    @JvmSynthetic internal fun snapshot() = DisplayHistory.snapshot()
}
