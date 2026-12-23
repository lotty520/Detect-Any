package com.detectany.app.ui

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.feature.report.ReportModel

/**
 * Group findings by threat and collectors by capability. Keep UI labels separate from evidence
 * identity.
 */

internal fun ReportModel.FindingView.evidenceTitle(): String = when (ruleId) {
    "hosting.droidplugin" -> "Suspected DroidPlugin hosting"
    "overlay.touch_obscured" -> "Obscured touch events"
    "input.accessibility_ratio" -> "Accessibility event ratio"
    "path.hybridmount.module_dir" -> "Kernel module directory"
    "network.vpn_active" -> "VPN active"
    "network.vpn_owner" -> "Always-on VPN configured"
    "network.global_proxy_set" -> "Global proxy configured"
    "network.proxy_set" -> {
        val type = when (raw["linkProxyType"]) {
            "HTTP" -> "HTTP proxy"
            "PAC" -> "Automatic proxy (PAC)"
            else -> "Proxy configured"
        }
        val wifiTypes = raw["additionalWifiProxyTypes"]
        when {
            wifiTypes == "HTTP" && raw["proxyLink"] == "VPN" && raw["linkProxyType"] == "HTTP" ->
                "HTTP proxy on VPN and Wi-Fi"
            wifiTypes != null && raw["proxyLink"] == "VPN" -> "VPN and Wi-Fi proxies"
            wifiTypes == "HTTP" -> "HTTP proxy on Wi-Fi"
            wifiTypes == "PAC" -> "Automatic proxy (PAC) on Wi-Fi"
            wifiTypes != null -> "Wi-Fi proxies"
            raw["proxyLink"] == "WIFI" -> "$type on Wi-Fi"
            raw["proxyLink"] == "VPN" -> "$type on VPN"
            else -> type
        }
    }
    else -> when {
        ruleId.startsWith("mount.overlay.") && raw["source"] != null -> "${raw["source"]} mount source"
        ruleId.startsWith("automation.") && raw["serviceRef"] != null ->
            "Service ${raw.getValue("serviceRef")}"
        else -> ruleId.substringAfterLast('.')
    }
}

// Threat groups.

data class ThreatMeta(
    val key: String,
    val name: String,
    val desc: String,
    /** Color by threat category. */
    val category: Finding.Category,
)

private fun systemCaMeta(key: String, name: String) = ThreatMeta(
    key, name, "System trust store contains a matching CA. Traffic interception is unconfirmed.",
    Finding.Category.NETWORK_MITM,
)

val THREATS: Map<String, ThreatMeta> = listOf(
    ThreatMeta("magisk", "Magisk", "Userspace root framework", Finding.Category.ROOT_USERSPACE),
    ThreatMeta("ksu", "KernelSU", "Kernel-space root (supercall)", Finding.Category.ROOT_KERNEL),
    ThreatMeta("ksunext", "KernelSU-Next", "KSU superset (built-in susfs)", Finding.Category.ROOT_KERNEL),
    ThreatMeta("sukisu", "SukiSU-Ultra", "KSU superset (high hiding)", Finding.Category.ROOT_KERNEL),
    ThreatMeta("apatch", "APatch", "Kernel root (KP + KPM)", Finding.Category.ROOT_KERNEL),
    ThreatMeta("hybridmount", "Hybrid Mount", "Kernel module directory visible. The host framework and mount mode are unconfirmed.", Finding.Category.ROOT_KERNEL),
    ThreatMeta("lsposed", "LSPosed", "Hook injection framework", Finding.Category.HOOK),
    systemCaMeta("reqable", "Reqable CA"),
    systemCaMeta("charles", "Charles Proxy CA"),
    systemCaMeta("burp", "Burp Suite CA"),
    systemCaMeta("fiddler", "Fiddler CA"),
    systemCaMeta("mitmproxy", "mitmproxy CA"),
    systemCaMeta("httptoolkit", "HTTP Toolkit CA"),
    ThreatMeta("zygisknext", "Zygisk Next", "Zygisk injection layer", Finding.Category.ZYGISK),
    ThreatMeta("rezygisk", "ReZygisk", "Zygisk injection layer (open fork)", Finding.Category.ZYGISK),
    ThreatMeta("trickystore", "TrickyStore", "Hardware attestation forgery (keybox)", Finding.Category.ATTESTATION_SPOOF),
    ThreatMeta("susfs", "susfs", "Kernel-level hiding capability", Finding.Category.ROOT_KERNEL),
    ThreatMeta("pif", "PIF", "Play Integrity fingerprint spoofing", Finding.Category.ATTESTATION_SPOOF),
    ThreatMeta("trustmealready", "TrustMeAlready", "Certificate validation bypass module", Finding.Category.HOOK),
    ThreatMeta("zygiskdetect", "Zygisk Detector", "Injection-detection tool installed", Finding.Category.ZYGISK),
    ThreatMeta("frida", "Frida", "Dynamic instrumentation framework", Finding.Category.INSTRUMENTATION),
    ThreatMeta("scrcpy", "scrcpy", "Screen mirroring / remote control", Finding.Category.SCREEN_SHARE),
    ThreatMeta("qemu", "QEMU Emulator", "Android emulator", Finding.Category.EMULATOR),
    ThreatMeta("vbox", "VirtualBox", "Emulator virtualization layer", Finding.Category.EMULATOR),
    ThreatMeta("bluestacks", "BlueStacks", "Android emulator", Finding.Category.EMULATOR),
    ThreatMeta("anydesk", "AnyDesk", "Remote desktop", Finding.Category.REMOTE_CONTROL),
    ThreatMeta("teamviewer", "TeamViewer", "Remote desktop", Finding.Category.REMOTE_CONTROL),
    ThreatMeta("airdroid", "AirDroid", "Remote management", Finding.Category.REMOTE_CONTROL),
    ThreatMeta("airmirror", "AirMirror", "Remote control", Finding.Category.REMOTE_CONTROL),
    ThreatMeta("vysor", "Vysor", "Screen mirroring", Finding.Category.SCREEN_SHARE),
    ThreatMeta("fakegps", "GPS Spoofer", "Location-spoofing app installed", Finding.Category.GPS_SPOOF),
    ThreatMeta("fakecamera", "Virtual Camera", "Camera-spoofing tool installed (KYC risk)", Finding.Category.CAMERA_SPOOF),
    ThreatMeta("deviceidchanger", "Device ID Spoofer", "IMEI/Android ID forging tool installed", Finding.Category.DEVICE_SPOOF),
    ThreatMeta("virtualnet", "Network Identity Spoofer", "Wi-Fi/cellular identity forgery module", Finding.Category.DEVICE_SPOOF),
    ThreatMeta("appenv", "Device Spoofing Tool", "Per-app device-info forgery module (appenv family)", Finding.Category.DEVICE_SPOOF),
    ThreatMeta("screenrecorder", "Screen Recorder", "Third-party screen-recording app installed", Finding.Category.SCREEN_SHARE),
    ThreatMeta("modmenu", "Mod Menu", "Game modification overlay", Finding.Category.OVERLAY_INJECTION),
).associateBy { it.key }

/** Group unnamed frameworks by category. */
private val CATEGORY_FALLBACK = mapOf(
    "HOOK" to "Hook Injection",
    "ROOT_KERNEL" to "Kernel Root",
    "ROOT_USERSPACE" to "Userspace Root",
    "ZYGISK" to "Zygisk Injection",
    "ATTESTATION_SPOOF" to "Attestation Spoofing",
    "REPACKAGED" to "Repackaged",
    "ANTI_DETECT_PRESENT" to "Hiding Stack / Anti-Detection",
    "GPS_SPOOF" to "GPS Spoofing",
    "CAMERA_SPOOF" to "Camera Spoofing",
    "DEVICE_SPOOF" to "Device Identity Spoofing",
    "SIM_ANOMALY" to "SIM Anomaly",
    "SCREEN_SHARE" to "Screen Sharing",
    "REMOTE_CONTROL" to "Remote Control / RAT",
    // Provide a fallback for every category, including findings with no framework.
    "INSTRUMENTATION" to "Dynamic Instrumentation",
    "VIRTUAL_ENV" to "Virtual Environment",
    "EMULATOR" to "Emulator",
    "NETWORK_MITM" to "Network & Trust Settings",
    "AUTOMATION" to "Automation Tools",
    "OVERLAY_INJECTION" to "Overlay Injection",
)

data class ThreatGroup(
    val key: String,
    val name: String,
    val desc: String,
    val category: Finding.Category,
    val findings: List<ReportModel.FindingView>,
    val worst: Confidence,
)

/** Keep the score key for navigation while describing only the evidence actually present. */
private fun evidenceMeta(key: String, findings: List<ReportModel.FindingView>): ThreatMeta? {
    if (findings.isNotEmpty() && findings.all { it.ruleId == "overlay.touch_obscured" }) {
        return ThreatMeta(key, "Touch obscuration", "A window covered part of this app during touch input.",
            Finding.Category.OVERLAY_INJECTION)
    }
    val meta = THREATS[key] ?: return null
    return when {
        key == "apatch" && findings.any { it.ruleId.startsWith("mount.overlay.") && it.raw["source"] != null } &&
            findings.none { it.ruleId == "behavior.apatch_supercall" } ->
            meta.copy(desc = "APatch mount source observed. Kernel interface access is unconfirmed.")
        key == "lsposed" && findings.any { it.ruleId == "mount.art_compiler.lsposed" } ->
            meta.copy(desc = "ART compiler mounted from the LSPosed module")
        key == "zygisknext" && findings.isNotEmpty() && findings.all { it.ruleId == "prop.zygisk_denylists" } ->
            meta.copy(name = "Zygisk signal", desc = "Strong Zygisk family indicator. This shared property cannot identify Zygisk Next on its own.")
        else -> meta
    }
}

internal const val APP_LIST_GROUP = "APP_LIST"

/** Filter existing references without losing equal observations or renumbering the report. */
internal fun ReportModel.evidenceGroups(filter: String? = null, focus: String? = null): List<ThreatGroup> {
    fun group(key: String, title: String, indices: List<Int>): ThreatGroup? {
        val rows = indices.map { findings[it] }.filter { filter == null || it.confidenceLabel == filter }
        if (rows.isEmpty()) return null
        val description = if (key == APP_LIST_GROUP) {
            "Local package matches only. Excluded from the score and verdict."
        } else {
            val frameworks = rows.map { it.framework }.distinct()
            val common = frameworks.singleOrNull()?.let { evidenceMeta(it, rows) }
            common?.let { "${it.name} · ${it.desc}" }.orEmpty()
        }
        return ThreatGroup(key, title, description, Finding.Category.valueOf(rows.first().category),
            rows, CONF_RANKS[rows.minOf { confRank(it.confidenceLabel) }])
    }
    return buildList {
        for (type in riskTypes) {
            group(type.code, "${type.code} · ${type.name}", type.evidenceIndices)?.let { add(it) }
        }
        group(APP_LIST_GROUP, "App list · unscored", appListEvidence)?.let { add(it) }
    }.sortedByDescending { it.key == focus }
}

/** Group threats with the strongest evidence first. */
fun groupByThreat(findings: List<ReportModel.FindingView>): List<ThreatGroup> {
    return findings
        .groupBy { f -> f.framework ?: CATEGORY_FALLBACK[f.category] ?: f.category }
        .map { (key, fs) ->
            val meta = evidenceMeta(key, fs)
            val worst = fs.minOf { confRank(it.confidenceLabel) }  // Lower ranks indicate stronger evidence.
            ThreatGroup(
                key = key,
                name = meta?.name ?: key,
                desc = meta?.desc ?: (CATEGORY_FALLBACK[fs.first().category] ?: ""),
                category = meta?.category ?: fs.first().let { Finding.Category.valueOf(it.category) },
                findings = fs,
                worst = CONF_RANKS[worst] ?: Confidence.C,
            )
        }
        .sortedWith(compareBy<ThreatGroup> { confRankLabel(it.worst) }.thenByDescending { it.findings.size })
}

private fun confRank(label: String): Int = when (label) { "STRONG" -> 0; "MED" -> 1; else -> 2 }
private fun confRankLabel(c: Confidence): Int = when (c) { Confidence.A -> 0; Confidence.B -> 1; else -> 2 }
private val CONF_RANKS = listOf(Confidence.A, Confidence.B, Confidence.C)  // Rank zero corresponds to grade A.

// Capability groups.

enum class CapabilityDomain(val title: String, val desc: String, val members: List<CollectorId>) {
    ENVIRONMENT("Filesystem & Mounts", "Signature paths, mount checks, system CAs and filesystem metadata", listOf(CollectorId.C1_PATH, CollectorId.C2_MOUNT)),
    PROPERTIES("Property Consistency", "Full property snapshot, area gaps, paired-prop deviation", listOf(CollectorId.C3_PROPERTY)),
    ENDPOINTS("Network Endpoints", "Unix domain sockets, file socket paths (gated)", listOf(CollectorId.C4_ENDPOINT)),
    APPS("App Fingerprints", "Declarative enumeration, cert pinning, DEX content probes", listOf(CollectorId.C5_APP_FINGERPRINT)),
    MEMORY("Memory & Injection Traces", "maps/smaps/solist cross-checks, RWX self-probe, fd linkage", listOf(CollectorId.C6_MEMORY_MAP)),
    INTEGRITY("Integrity & Self-Protection", "prologue/GOT verification, signature digest, anti-debug", listOf(CollectorId.C7_CODE_INTEGRITY)),
    ATTEST("Hardware Attestation (L3)", "Keymaster chain, CRL, field cross-checks", listOf(CollectorId.C13_ATTESTATION)),
    KERNEL("Kernel Interface Behavior", "supercall probes, SELinux errno semantics, triple-path diff", listOf(CollectorId.C8_BEHAVIOR)),
    INSTRUMENTATION("Instrumentation Detection", "Frida defenses: strings / D-Bus protocol / RWX pages", listOf(CollectorId.C9_INSTRUMENTATION)),
    VIRTUAL_ENV("Virtual Environment", "4-dimension emulator cross: props/hardware/sensors/GL", listOf(CollectorId.C10_VIRTUAL_ENV)),
    BEHAVIORAL("Behavioral Anomalies", "VPN/proxy/accessibility automation/battery", listOf(CollectorId.C11_BEHAVIORAL)),
    SCREEN_SHARE("Screen Share Detection", "scrcpy sockets/HID, virtual displays, remote desktop, touch obscuration", listOf(CollectorId.C12_SCREEN_SHARE)),
}

/** Short collector names for evidence and capability rows. */
val CollectorId.shortName: String
    get() = when (this) {
        CollectorId.C1_PATH -> "Path Probing"
        CollectorId.C2_MOUNT -> "Mounts, Device IDs & System CAs"
        CollectorId.C3_PROPERTY -> "Property Enumeration"
        CollectorId.C4_ENDPOINT -> "Endpoint Probing"
        CollectorId.C5_APP_FINGERPRINT -> "App Fingerprints"
        CollectorId.C6_MEMORY_MAP -> "Memory Maps"
        CollectorId.C7_CODE_INTEGRITY -> "Integrity Check"
        CollectorId.C8_BEHAVIOR -> "Behavior Probes"
        CollectorId.C9_INSTRUMENTATION -> "Instrumentation Probes"
        CollectorId.C10_VIRTUAL_ENV -> "Virtual Environment"
        CollectorId.C11_BEHAVIORAL -> "Behavioral Detection"
        CollectorId.C12_SCREEN_SHARE -> "Screen Share"
        CollectorId.C13_ATTESTATION -> "Hardware Attestation"
    }
