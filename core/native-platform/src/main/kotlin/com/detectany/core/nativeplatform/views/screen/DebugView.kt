package com.detectany.core.nativeplatform.views.screen

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.os.BatteryManager
import android.os.Build
import android.os.Debug
import android.provider.Settings

enum class Power { NONE, AC, USB, WIRELESS, DOCK, UNKNOWN }

data class DebugView(
    val developer: Boolean?, val usb: Boolean?, val wireless: Boolean?,
    val power: Power, val debuggable: Boolean?, val attached: Boolean?,
)

/** Sample once per C12 scan. No shell identity, observer registration or settings writes. */
object DebugViews {
    // AOSP setting name, not an SDK guarantee. Never use it to infer a live connection.
    private const val WIFI_DEBUGGING = "adb_wifi_enabled"

    fun read(context: Context, includePower: Boolean = true): DebugView = sample(
        api = Build.VERSION.SDK_INT,
        plugged = {
            if (!includePower) null else context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
                ?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1)
        },
        debuggable = { context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 },
        debugger = { Debug.isDebuggerConnected() },
        setting = { key -> Settings.Global.getInt(context.contentResolver, key, -1) },
    )

    fun sample(
        api: Int,
        plugged: () -> Int? = { null },
        debuggable: () -> Boolean? = { null },
        debugger: () -> Boolean? = { null },
        setting: (String) -> Int,
    ): DebugView {
        // A third-party read can be masked to zero even when the switch is on.
        fun enabled(key: String): Boolean? = if (observe { setting(key) } == 1) true else null
        return DebugView(
            developer = enabled(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED),
            usb = enabled(Settings.Global.ADB_ENABLED),
            wireless = if (api >= 30) enabled(WIFI_DEBUGGING) else null,
            power = when (val power = observe(plugged)) {
                0 -> Power.NONE
                BatteryManager.BATTERY_PLUGGED_AC -> Power.AC
                BatteryManager.BATTERY_PLUGGED_USB -> Power.USB
                BatteryManager.BATTERY_PLUGGED_WIRELESS -> Power.WIRELESS
                else -> if (api >= 33 && power == BatteryManager.BATTERY_PLUGGED_DOCK) Power.DOCK
                    else Power.UNKNOWN
            },
            debuggable = observe(debuggable),
            attached = observe(debugger),
        )
    }

    private inline fun <T> observe(read: () -> T): T? = try {
        read()
    } catch (_: RuntimeException) {
        // A denied or unavailable platform service affects only this field.
        null
    }
}
