package com.detectany.collectors.behaviorcheck

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import com.detectany.core.nativeplatform.views.ServiceViews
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

    fun read(context: Context, policy: AccessibilityPolicy, facts: PostureObservation? = null): Result = collect(
        policy = policy,
        facts = facts,
        settings = { ServiceViews.settings(context) },
        profiles = {
            ServiceViews.profiles(context).mapValues { (_, p) ->
                Profile(p.capabilities, p.eventTypes, p.packageCount, p.canTakeScreenshot, p.systemApp)
            }
        },
    )

    fun collect(
        settings: () -> String?,
        profiles: () -> Map<String, Profile>,
        policy: AccessibilityPolicy = AccessibilityPolicy(),
        facts: PostureObservation? = null,
    ): Result {
        val enabled = try {
            ServiceViews.enabled(settings(), policy.allowlist)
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
            facts?.service(pkg, known, profile)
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
