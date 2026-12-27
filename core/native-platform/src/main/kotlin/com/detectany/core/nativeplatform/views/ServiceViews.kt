package com.detectany.core.nativeplatform.views

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager

/** Local observations of enabled components only. */
object ServiceViews {
    class Profile(val capabilities: Int, val eventTypes: Int, val packageCount: Int,
                  val canTakeScreenshot: Boolean?, val systemApp: Boolean)

    fun settings(context: Context): String? =
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)

    fun profiles(context: Context): Map<String, Profile> {
        val manager = context.getSystemService(AccessibilityManager::class.java)
        return manager?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .orEmpty().mapNotNull { info ->
                val key = component(info.id ?: return@mapNotNull null) ?: return@mapNotNull null
                key to Profile(
                    info.capabilities, info.eventTypes, info.packageNames?.size ?: 0,
                    canTakeScreenshot = if (Build.VERSION.SDK_INT >= 30) {
                        info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT != 0
                    } else null,
                    systemApp = (info.resolveInfo?.serviceInfo?.applicationInfo?.flags ?: 0) and
                        ApplicationInfo.FLAG_SYSTEM != 0,
                )
            }.toMap()
    }

    // Normalize pkg/.Service and pkg/pkg.Service, retaining case for the actual component join.
    private fun component(value: String): String? {
        val pkg = value.substringBefore('/')
        val name = value.substringAfter('/', "")
        if (pkg.isBlank() || name.isBlank() || '/' in name) return null
        return if (name.startsWith('.')) "$pkg/$pkg$name" else value
    }

    fun enabled(value: String?, allowlist: Set<String>): List<String> =
        value.orEmpty().split(':').mapNotNull(::component).distinct().filterNot { svc ->
            val pkg = svc.substringBefore('/')
            allowlist.any { pkg.startsWith(it, ignoreCase = true) }
        }

    fun mask(known: Boolean, capabilities: Int?, screenshot: Boolean?): Int {
        var mask = if (known) 1 else 0
        if (capabilities != null) {
            mask = mask or 2
            if (capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0) mask = mask or 4
            if (capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0) mask = mask or 8
            if (screenshot != null) mask = mask or 16
            if (screenshot == true) mask = mask or 32
        }
        return mask
    }

    fun isKnownAutomation(
        svc: String,
        knownPackages: Set<String>,
        componentMarkers: Set<String>,
    ): Boolean {
        val svcLower = svc.lowercase()
        val pkg = svc.substringBefore("/").lowercase()
        return knownPackages.any { pkg.contains(it.lowercase()) } ||
            componentMarkers.any { svcLower.contains(it) }
    }

    /**
     * Account for thread name truncation and older instrumentation prefixes.
     */
    fun isInstrumentationThread(comm: String): Boolean =
        comm.startsWith("instr:", ignoreCase = true) || comm.equals("instrumentation", ignoreCase = true)
}
