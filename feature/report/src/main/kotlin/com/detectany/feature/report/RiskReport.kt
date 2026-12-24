package com.detectany.feature.report

import com.detectany.core.engine.ScanCoverage
import com.detectany.core.engine.isAppListEvidence
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category
import kotlinx.serialization.Serializable

@Serializable
enum class RiskRating {
    LOW, MEDIUM, HIGH, INSUFFICIENT;

    companion object {
        fun of(score: Int, coverage: ScanCoverage.State) = when {
            score >= 70 -> HIGH
            score >= 40 -> MEDIUM
            coverage != ScanCoverage.State.COMPLETE -> INSUFFICIENT
            else -> LOW
        }
    }
}

@Serializable
data class RiskSummary(val score: Int, val rating: RiskRating, val conclusive: Boolean, val coverage: String) {
    internal constructor(score: Int, conclusive: Boolean, state: ScanCoverage.State) :
        this(score, RiskRating.of(score, state), conclusive, state.name)
}

/** Zero-based references into findings keep repeated observations distinct. */
@Serializable
data class RiskTypeHit(val code: String, val name: String, val evidenceIndices: List<Int>)

internal data class EvidenceIndex(val riskTypes: List<RiskTypeHit>, val appListEvidence: List<Int>) {
    companion object {
        fun build(findings: List<Finding>): EvidenceIndex {
            val apps = mutableListOf<Int>()
            val groups = linkedMapOf<RiskType, MutableList<Int>>()
            findings.forEachIndexed { index, finding ->
                if (finding.isAppListEvidence) apps.add(index)
                else groups.getOrPut(RiskType.of(finding)) { mutableListOf() }.add(index)
            }
            val hits = groups.entries.sortedWith(
                compareBy<Map.Entry<RiskType, List<Int>>> { group ->
                    group.value.minOf { findings[it].confidence.ordinal }
                }.thenBy { it.key.name },
            ).map { (type, indices) -> RiskTypeHit(type.name, type.title, indices) }
            return EvidenceIndex(hits, apps)
        }
    }
}

/** Stable public codes. Observation labels describe what was seen without asserting intent. */
internal enum class RiskType(val title: String) {
    R101("Kernel root indicators"),
    R102("Userspace root indicators"),
    R103("Boot integrity mismatch"),
    R104("System mount changes"),
    R105("Concealment indicators"),
    R106("Attestation anomalies"),
    R107("Development build indicators"),
    R201("Hook indicators"),
    R202("Zygisk indicators"),
    R203("Dynamic instrumentation indicators"),
    R204("Process tracing at sample time"),
    R205("App integrity mismatch"),
    R206("Memory mapping anomalies"),
    R301("Emulator indicators"),
    R302("Virtual environment"),
    R303("Cloned user profile"),
    R304("Sensor anomalies"),
    R305("Battery telemetry anomalies"),
    R401("Accessibility services enabled"),
    R402("Automation indicators"),
    R403("Accessibility input"),
    R404("Synthetic input"),
    R405("Test instrumentation"),
    R501("Screen sharing indicators"),
    R502("Screen recording"),
    R503("Remote control indicators"),
    R504("Virtual display"),
    R505("Obscured touch"),
    R601("VPN indicators"),
    R602("Proxy settings"),
    R603("System certificate changes"),
    R604("Network trust indicators"),
    R701("Device identity anomalies"),
    R702("Location anomalies"),
    R703("Camera anomalies"),
    R704("Time zone and SIM mismatch"),
    R801("SIM state anomalies"),
    R803("SIM country mismatch"),
    R999("Other observations");

    companion object {
        fun of(f: Finding): RiskType {
            val id = f.ruleId
            return when {
                id == "prop.verified_boot_lie" -> R103
                id == "prop.zygisk_denylists" -> R202
                id == "prop.test_keys" || id == "prop.debuggable" -> R107
                id == "mount.system_ca_tmpfs" || id.startsWith("system_ca.") -> R603
                id.startsWith("mount.overlay.") || id.startsWith("mount.art_compiler.") ||
                    id == "mount.art_data_override" || id == "mount.overlay_view" -> R104
                id == "selfguard.debugger_attached" || id == "selfguard.tracer_pid" -> R204
                id == "mem.maps_tampered" || id == "mem.hidden_mapping" -> R206
                id == "virtual.clone_user" -> R303
                id.startsWith("emulator.sensor") -> R304
                id.startsWith("battery.") -> R305
                id.startsWith("automation.known.") || id.startsWith("automation.unknown.") -> R401
                id == "input.accessibility_ratio" -> R403
                id == "input.synthetic_ratio" || id == "screenshare.virtual_input" -> R404
                id == "automation.instrumented" -> R405
                id == "screenshare.recording_active" -> R502
                id == "screenshare.virtual_display_shell_control" -> R503
                id.startsWith("screenshare.virtual_display_") -> R504
                id.startsWith("network.vpn") -> R601
                id == "network.proxy_set" || id == "network.global_proxy_set" -> R602
                id == "geo.tz_sim_mismatch" -> R704
                id == "sim.iso_mismatch" -> R803
                else -> when (f.category) {
                    Category.ROOT_KERNEL -> R101
                    Category.ROOT_USERSPACE -> R102
                    Category.ANTI_DETECT_PRESENT -> R105
                    Category.ATTESTATION_SPOOF -> R106
                    Category.HOOK -> R201
                    Category.ZYGISK -> R202
                    Category.INSTRUMENTATION -> R203
                    Category.REPACKAGED -> R205
                    Category.EMULATOR -> R301
                    Category.VIRTUAL_ENV -> R302
                    Category.AUTOMATION -> R402
                    Category.SCREEN_SHARE -> R501
                    Category.REMOTE_CONTROL -> R503
                    Category.OVERLAY_INJECTION -> R505
                    Category.NETWORK_MITM -> R604
                    Category.DEVICE_SPOOF -> R701
                    Category.GPS_SPOOF -> R702
                    Category.CAMERA_SPOOF -> R703
                    Category.SIM_ANOMALY -> R801
                    Category.SPEED_HACK -> R999 // Historical category only.
                }
            }
        }
    }
}
