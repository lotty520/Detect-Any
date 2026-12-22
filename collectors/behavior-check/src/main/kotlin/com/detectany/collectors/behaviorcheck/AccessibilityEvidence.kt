package com.detectany.collectors.behaviorcheck

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding

data class AccessibilityPolicy(
    val knownPackages: Set<String> = emptySet(),
    val componentMarkers: Set<String> = emptySet(),
    val allowlist: Set<String> = emptySet(),
)

/** Only describe enabled components. Capabilities never change the grade. */
internal object AccessibilityEvidence {
    data class Result(val findings: List<Finding>, val settingsUnavailable: Boolean = false)

    data class Profile(
        val capabilities: Int,
        val eventTypes: Int,
        val packageCount: Int,
        val canTakeScreenshot: Boolean?,
        val systemApp: Boolean = false,
    ) {
        fun fields(): Map<String, String> = mapOf(
            "canRetrieveWindowContent" to
                (capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0).toString(),
            "canPerformGestures" to
                (capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0).toString(),
            "canTakeScreenshot" to (canTakeScreenshot?.toString() ?: "unsupported"),
            "eventTypes" to "0x" + eventTypes.toUInt().toString(16),
            "packageScope" to if (packageCount == 0) "all" else "limited ($packageCount)",
        )
    }

    fun read(context: Context, policy: AccessibilityPolicy): Result = collect(
        policy = policy,
        settings = {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        },
        profiles = {
            val manager = context.getSystemService(AccessibilityManager::class.java)
            manager?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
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
        },
    )

    // Normalize pkg/.Service and pkg/pkg.Service, retaining case for the actual component join.
    private fun component(value: String): String? {
        val pkg = value.substringBefore('/')
        val name = value.substringAfter('/', "")
        if (pkg.isBlank() || name.isBlank() || '/' in name) return null
        return if (name.startsWith('.')) "$pkg/$pkg$name" else value
    }

    fun collect(
        settings: () -> String?,
        profiles: () -> Map<String, Profile>,
        policy: AccessibilityPolicy = AccessibilityPolicy(),
    ): Result {
        val enabled = try {
            settings().orEmpty().split(':').mapNotNull(::component).distinct().filterNot { svc ->
                val pkg = svc.substringBefore('/')
                policy.allowlist.any { pkg.startsWith(it, ignoreCase = true) }
            }
        } catch (_: RuntimeException) {
            return Result(emptyList(), settingsUnavailable = true)
        }
        if (enabled.isEmpty()) return Result(emptyList())
        // The framework may return only a subset. Keep settings evidence when metadata is missing.
        val descriptions = try {
            profiles()
        } catch (_: RuntimeException) {
            emptyMap()
        }
        return Result(enabled.mapNotNull { svc ->
            val pkg = svc.substringBefore('/').lowercase()
            val profile = descriptions[svc]
            // Without a local allowlist, use the system flag on the enabled service itself.
            if (policy.allowlist.isEmpty() && profile?.systemApp == true) return@mapNotNull null
            val known = AutomationMatching.isKnownAutomation(svc, policy.knownPackages, policy.componentMarkers)
            val label = if (known) "Known automation tool" else "Unclassified service"
            Finding(
                ruleId = if (known) "automation.known.$pkg" else "automation.unknown.$pkg",
                collector = CollectorId.C11_BEHAVIORAL,
                confidence = if (known) Confidence.B else Confidence.C,
                category = Finding.Category.AUTOMATION,
                framework = if (known) pkg.substringAfterLast(".") else null,
                detail = "$label: accessibility service enabled for $svc" +
                    if (profile == null) " (capabilities unknown)" else "",
                raw = buildMap {
                    put("pkgHash", pkg.hashCode().toString())
                    put("known", known.toString())
                    put("component", svc)
                    put("serviceInfo", if (profile == null) "unknown" else "available")
                    if (profile != null) putAll(profile.fields())
                },
            )
        })
    }
}
