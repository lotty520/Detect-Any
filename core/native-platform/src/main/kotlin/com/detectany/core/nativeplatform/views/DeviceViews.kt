package com.detectany.core.nativeplatform.views

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.telephony.TelephonyManager
import java.io.File

/** Short-lived Android readings shared with local diagnostics. Never serialize these objects. */
object DeviceViews {
    const val LOADED = 10

    private inline fun <T> observe(read: () -> T): T? = try {
        read()
    } catch (_: RuntimeException) {
        null
    }

    fun readInstrumentationClass(): String? = runCatching {
        val at = Class.forName("android.app.ActivityThread").getMethod("currentActivityThread").invoke(null)
            ?: return@runCatching null
        val field = at.javaClass.getDeclaredField("mInstrumentation")
        field.isAccessible = true
        (field.get(at) as? android.app.Instrumentation)?.javaClass?.name
    }.getOrNull()?.takeIf { it != "android.app.Instrumentation" } // The base class is normal on a cold start.

    class Sim(val available: Boolean?, val states: List<Int> = emptyList(),
              val simIso: String = "", val networkIso: String = "", val operatorBlank: Boolean = false) {
        val loaded = states.count { it == LOADED }
        val absent = states.count { it == TelephonyManager.SIM_STATE_ABSENT }
        val differ = simIso.isNotBlank() && networkIso.isNotBlank() && simIso != networkIso
    }

    fun sim(context: Context): Sim {
        val tm = observe { context.getSystemService(TelephonyManager::class.java) } ?: return Sim(null)
        val available = observe { context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY) }
        if (available != true) return Sim(available)
        @Suppress("DEPRECATION")
        val count = observe { if (Build.VERSION.SDK_INT >= 30) tm.activeModemCount else tm.phoneCount } ?: 0
        if (count <= 0) return Sim(true)
        require(count <= 64)
        val states = List(count) { slot ->
            if (Build.VERSION.SDK_INT >= 26) observe { tm.getSimState(slot) } ?: TelephonyManager.SIM_STATE_UNKNOWN
            else TelephonyManager.SIM_STATE_UNKNOWN
        }
        if (LOADED !in states) return Sim(true, states)
        val country = observe { tm.simCountryIso }.orEmpty()
        val blank = observe { tm.simOperator }.isNullOrBlank()
        return Sim(true, states, country, observe { tm.networkCountryIso }.orEmpty(), blank)
    }

    class Region(val sim: String, val zone: String, val id: String, val locale: String) {
        val differs get() = zone != sim
        val localeDiffers get() = locale.takeIf { differs && it.isNotEmpty() }?.let { it != sim }
    }

    fun region(context: Context): Region? {
        val tm = observe { context.getSystemService(android.telephony.TelephonyManager::class.java) }
            ?: return null
        val simIso = observe { tm.simCountryIso }?.uppercase().orEmpty()
        if (simIso.isBlank()) return null

        val tzId = java.util.TimeZone.getDefault().id
        val tzRegion = observe { android.icu.util.TimeZone.getRegion(tzId) }?.uppercase().orEmpty()
        if (tzRegion.isBlank() || tzRegion == "001") return null // Region 001 represents zones such as UTC.
        val locale = if (tzRegion != simIso) java.util.Locale.getDefault().country.uppercase() else ""
        return Region(simIso, tzRegion, tzId, locale)
    }

    class Battery(val present: Boolean, val level: Int, val voltage: Int, val temp: Int,
                  val status: Int, val emptySupply: Boolean?)

    fun battery(context: Context): Battery? {
        val intent = observe {
            context.registerReceiver(null, android.content.IntentFilter(android.content.Intent.ACTION_BATTERY_CHANGED))
        } ?: return null

        val present = observe { intent.getBooleanExtra(android.os.BatteryManager.EXTRA_PRESENT, true) } ?: true
        val level = observe { intent.getIntExtra(android.os.BatteryManager.EXTRA_LEVEL, -1) } ?: -1
        val voltage = observe { intent.getIntExtra(android.os.BatteryManager.EXTRA_VOLTAGE, -1) } ?: -1 // mV
        val temp = observe { intent.getIntExtra(android.os.BatteryManager.EXTRA_TEMPERATURE, -1) } ?: -1 // 0.1°C
        val status = observe { intent.getIntExtra(android.os.BatteryManager.EXTRA_STATUS, -1) } ?: -1
        val supply = if (present) observe { File("/sys/class/power_supply").list()?.isEmpty() } else null
        return Battery(present, level, voltage, temp, status, supply)
    }
}
