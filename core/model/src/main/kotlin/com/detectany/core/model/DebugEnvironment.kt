package com.detectany.core.model

enum class PowerSource { NONE, AC, USB, WIRELESS, DOCK, UNKNOWN }

/** Local context only. A null observation must never be presented as a negative reading. */
data class DebugEnvironment(
    val developerModeEnabled: Boolean?,
    val usbDebuggingEnabled: Boolean?,
    val wirelessDebuggingEnabled: Boolean?,
    val powerSource: PowerSource,
    val appDebuggable: Boolean?,
    val debuggerAttached: Boolean?,
) {
    // The public app APIs do not establish a transport or the current host's trust state.
    val adbConnected: Boolean? get() = null
    val adbAuthorized: Boolean? get() = null

    fun toMeta(): Map<String, String> = mapOf(
        "developerModeEnabled" to developerModeEnabled.observation(),
        "adbEnabled" to usbDebuggingEnabled.observation(),
        "wirelessDebuggingEnabled" to wirelessDebuggingEnabled.observation(),
        "powerSource" to powerSource.name,
        "appDebuggable" to appDebuggable.observation(),
        "debuggerAttached" to debuggerAttached.observation(),
    )

    private fun Boolean?.observation(): String = this?.toString() ?: "unknown"

    companion object {
        fun from(result: CollectorResult): DebugEnvironment? {
            if (result.collector != CollectorId.C12_SCREEN_SHARE || result.status == CollectorResult.Status.BLOCKED) return null
            val meta = result.meta
            if ("adbEnabled" !in meta) return null
            // Legacy "false" may have been an access failure. Accept only positive switch readings.
            fun enabled(key: String) = meta[key]?.toBooleanStrictOrNull()?.takeIf { it }
            return DebugEnvironment(
                developerModeEnabled = enabled("developerModeEnabled"),
                usbDebuggingEnabled = enabled("adbEnabled"),
                wirelessDebuggingEnabled = enabled("wirelessDebuggingEnabled"),
                powerSource = when (val source = meta["powerSource"]) {
                    null -> if (meta["usbPowered"] == "true") PowerSource.USB else PowerSource.UNKNOWN
                    else -> PowerSource.entries.find { it.name == source } ?: PowerSource.UNKNOWN
                },
                appDebuggable = meta["appDebuggable"]?.toBooleanStrictOrNull(),
                debuggerAttached = meta["debuggerAttached"]?.toBooleanStrictOrNull(),
            )
        }
    }
}
