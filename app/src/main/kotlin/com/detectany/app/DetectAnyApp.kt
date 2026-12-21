package com.detectany.app

import android.app.Application
import java.security.Security

/**
 * Prefer the installed GMS TLS provider on older Android releases. Keep platform TLS if unavailable.
 */
class DetectAnyApp : Application() {

    /**
     * Share a single orchestrator across activity recreation to avoid duplicate refreshes and thread
     * pools.
     */
    val scanOrchestrator: ScanOrchestrator by lazy { ScanOrchestrator(this) }

    override fun onCreate() {
        super.onCreate()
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
