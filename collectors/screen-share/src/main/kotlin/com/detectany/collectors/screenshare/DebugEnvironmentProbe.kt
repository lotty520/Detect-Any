package com.detectany.collectors.screenshare

import android.content.Context
import com.detectany.core.model.DebugEnvironment
import com.detectany.core.model.PowerSource
import com.detectany.core.nativeplatform.views.screen.DebugView
import com.detectany.core.nativeplatform.views.screen.DebugViews

internal object DebugEnvironmentProbe {
    private fun DebugView.model() =
        DebugEnvironment(developer, usb, wireless, PowerSource.valueOf(power.name), debuggable, attached)

    fun read(context: Context) = DebugViews.read(context).model()

    internal fun sample(
        api: Int,
        plugged: () -> Int? = { null },
        debuggable: () -> Boolean? = { null },
        debugger: () -> Boolean? = { null },
        setting: (String) -> Int,
    ): DebugEnvironment = DebugViews.sample(api, plugged, debuggable, debugger, setting).model()
}
