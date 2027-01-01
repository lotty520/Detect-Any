package com.detectany.sources.radio

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.telephony.TelephonyManager
import com.detectany.next.NextFrame
import com.detectany.sources.ReadWindow
import com.detectany.sources.SourceFrame

/** No permission request or shared state. Resolve platform services only inside the consent window. */
object AndroidRadio {
    fun capture(context: Context, level: Int, allowed: () -> Boolean,
                assemble: (ReadWindow) -> NextFrame.Frame): SourceFrame.Packet =
        RadioCapture.capture(level, allowed, RoundPhone(context, allowed)::open, assemble)
}

internal class RoundPhone(private val context: Context, allowed: () -> Boolean) {
    private val check: () -> Unit = {
        if (!allowed() || Thread.currentThread().isInterrupted) throw java.util.concurrent.CancellationException()
    }
    private val service by lazy { observe(check) { context.getSystemService(TelephonyManager::class.java) } }
    val regionCountry by lazy { observe(check) { service.get()?.simCountryIso } }

    fun open(): Radio? = service.get()?.let { tm ->
        object : Radio {
            override fun available() = context.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
            @Suppress("DEPRECATION")
            override fun count() = if (Build.VERSION.SDK_INT >= 30) tm.activeModemCount else tm.phoneCount
            override fun state(index: Int) = if (Build.VERSION.SDK_INT >= 26) tm.getSimState(index)
                else TelephonyManager.SIM_STATE_UNKNOWN
            override fun country(): String? = regionCountry.get()
            override fun network(): String? = tm.networkCountryIso
            override fun operatorBlank(): Boolean? = tm.simOperator?.isBlank()
        }
    }
}
