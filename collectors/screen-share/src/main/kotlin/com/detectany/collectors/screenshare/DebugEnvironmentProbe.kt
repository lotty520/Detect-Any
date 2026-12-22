package com.detectany.collectors.screenshare

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.os.BatteryManager
import android.os.Build
import android.os.Debug
import android.provider.Settings
import com.detectany.core.model.DebugEnvironment
import com.detectany.core.model.PowerSource

/** Sample once per C12 scan. No shell identity, observer registration or settings writes. */
internal object DebugEnvironmentProbe {
    // AOSP setting name, not an SDK guarantee. Never use it to infer a live connection.
    private const val WIFI_DEBUGGING = "adb_wifi_enabled"

    fun read(context: Context): DebugEnvironment = sample(
        api = Build.VERSION.SDK_INT,
        plugged = {
            context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
                ?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1)
        },
        debuggable = { context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 },
        debugger = { Debug.isDebuggerConnected() },
        setting = { key -> Settings.Global.getInt(context.contentResolver, key, -1) },
    )

    internal fun sample(
        api: Int,
        plugged: () -> Int? = { null },
        debuggable: () -> Boolean? = { null },
        debugger: () -> Boolean? = { null },
        setting: (String) -> Int,
    ): DebugEnvironment {
        // A third-party read can be masked to zero even when the switch is on.
        fun enabled(key: String): Boolean? = if (observe { setting(key) } == 1) true else null
        return DebugEnvironment(
            developerModeEnabled = enabled(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED),
            usbDebuggingEnabled = enabled(Settings.Global.ADB_ENABLED),
            wirelessDebuggingEnabled = if (api >= 30) enabled(WIFI_DEBUGGING) else null,
            powerSource = when (val power = observe(plugged)) {
                0 -> PowerSource.NONE
                BatteryManager.BATTERY_PLUGGED_AC -> PowerSource.AC
                BatteryManager.BATTERY_PLUGGED_USB -> PowerSource.USB
                BatteryManager.BATTERY_PLUGGED_WIRELESS -> PowerSource.WIRELESS
                else -> if (api >= 33 && power == BatteryManager.BATTERY_PLUGGED_DOCK) PowerSource.DOCK
                    else PowerSource.UNKNOWN
            },
            appDebuggable = observe(debuggable),
            debuggerAttached = observe(debugger),
        )
    }

    private inline fun <T> observe(read: () -> T): T? = try {
        read()
    } catch (_: RuntimeException) {
        // A denied or unavailable platform service affects only this field.
        null
    }
}
