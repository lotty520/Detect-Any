package com.detectany.app

import android.app.Application
import com.detectany.collectors.screenshare.DisplayEventMonitor
import java.security.Security

/**
 * Prefer the installed GMS TLS provider on older Android releases. Keep platform TLS if unavailable.
 */
class DetectAnyApp : Application() {
    internal lateinit var displayEvents: AutoCloseable

    /**
     * Share a single orchestrator across activity recreation to avoid duplicate refreshes and thread
     * pools.
     */
    val scanOrchestrator: ScanOrchestrator by lazy { ScanOrchestrator(this) }

    // The opt-in controller keeps one in-flight scan across activity recreation.
    internal val collectionController by lazy { createCollectionController(this) }

    override fun onCreate() {
        super.onCreate()
        IdentityDebug.install(this)
        displayEvents = DisplayEventMonitor.install(this)
        installGmsConscryptIfAvailable()
    }

    /** Use the GMS provider before API 29 when available. */
    private fun installGmsConscryptIfAvailable() {
        runCatching {
            if (android.os.Build.VERSION.SDK_INT < 29) {
                val gms = Security.getProvider("GmsCore_OpenSSL")
                if (gms != null && Security.getProviders().firstOrNull() !== gms) {
                    Security.removeProvider("GmsCore_OpenSSL")
                    Security.insertProviderAt(gms, 1)
                }
            }
        }
    }
}
