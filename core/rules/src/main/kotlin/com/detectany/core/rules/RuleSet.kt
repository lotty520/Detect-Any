package com.detectany.core.rules

import com.detectany.core.model.Finding
import kotlinx.serialization.Serializable

/** Map evidence identifiers to frameworks, categories and weights. */
@Serializable
data class RuleSet(
    val version: Long,
    val rules: List<RuleDef> = emptyList(),
) {
    @Serializable
    data class RuleDef(
        val id: String,
        val framework: String? = null,
        val category: String? = null,
        /** Prefix matched against Finding.ruleId. */
        val matchRuleIdPrefixes: List<String>,
        val weight: Int = 10,
    )
}

/** One rule and its supporting observations. */
data class RuleHit(
    val rule: RuleSet.RuleDef,
    val matchedFindingRuleIds: List<String>,
)

/**
 * Evaluate collector findings separately from data collection.
 */
class RulesEngine(private val ruleSet: RuleSet) {

    /**
     * Assign each finding to one best rule. Overlapping prefixes must not duplicate attribution or
     * score. A rule can aggregate multiple findings.
     */
    fun evaluate(findings: List<Finding>): List<RuleHit> {
        // Select the longest matching prefix.
        val bestRuleByFinding = findings.map { f ->
            // Break ties by framework specificity and then declaration order.
            var bestLen = -1
            var best: RuleSet.RuleDef? = null
            ruleSet.rules.forEachIndexed { _, rule ->
                // Some legacy C9 IDs share the prefix but belong to overlay tools.
                if (rule.id == "rule.frida" && f.category != Finding.Category.INSTRUMENTATION) {
                    return@forEachIndexed
                }
                val len = rule.matchRuleIdPrefixes.filter { f.ruleId.startsWith(it) }.maxOfOrNull { it.length } ?: return@forEachIndexed
                val better = when {
                    best == null -> true
                    len > bestLen -> true
                    // Prefer a framework-specific rule to a generic rule at equal length.
                    len == bestLen && rule.framework != null && best!!.framework == null -> true
                    else -> false
                }
                if (better) { bestLen = len; best = rule }
            }
            best
        }
        val hits = mutableListOf<RuleHit>()
        for (rule in ruleSet.rules) {
            val matched = findings.indices.filter { bestRuleByFinding[it] === rule }
                .map { findings[it].ruleId }
                .distinct()
            if (matched.isNotEmpty()) {
                hits.add(RuleHit(rule, matched))
            }
        }
        return hits
    }
}

/** Initial mapping of framework evidence to rules. */
object BundledRuleSet {

    val ruleSet = RuleSet(
        version = 4,
        rules = listOf(
            // Magisk evidence.
            RuleSet.RuleDef("rule.magisk", framework = "magisk", matchRuleIdPrefixes = listOf("app.magisk", "mount.source_magisk", "mount.debug_ramdisk", "path.debug_ramdisk", "sock.fs.magisk_socket", "prop.init_svc_magisk", "prop.magisk_version", "mount.stdev_deviation", "behavior.selinux_label.magisk"), weight = 12),
            // KernelSU family.
            RuleSet.RuleDef("rule.ksu", framework = "ksu", matchRuleIdPrefixes = listOf("behavior.ksu_supercall", "app.ksu", "path.ksu", "sock.ksud", "behavior.legacy_prctl", "behavior.selinux_label.ksu_file"), weight = 14),
            RuleSet.RuleDef("rule.ksunext", framework = "ksunext", matchRuleIdPrefixes = listOf("app.ksunext"), weight = 12),
            RuleSet.RuleDef("rule.sukisu", framework = "sukisu", matchRuleIdPrefixes = listOf("app.sukisu"), weight = 12),
            // APatch evidence.
            RuleSet.RuleDef("rule.apatch", framework = "apatch", matchRuleIdPrefixes = listOf("behavior.apatch_supercall", "app.apatch", "path.apatch"), weight = 14),
            // ---- LSPosed ----
            RuleSet.RuleDef("rule.lsposed", framework = "lsposed", matchRuleIdPrefixes = listOf("sock.lsposed", "mem.known_path", "behavior.selinux_label.lsposed", "path.riru", "prop.riru_bridge", "path.lsposed", "app.lsposed_manager"), weight = 12),
            // Zygisk implementations.
            RuleSet.RuleDef("rule.zygisknext", framework = "zygisknext", matchRuleIdPrefixes = listOf("behavior.nativebridge_sticky", "path.zygisk", "sock.zygiskd", "sock.fs.zygisk", "path.rezygisk", "mem.injected_memfd", "prop.zygisk_denylists"), weight = 12),
            RuleSet.RuleDef("rule.rezygisk", framework = "rezygisk", matchRuleIdPrefixes = listOf("path.rezygisk"), weight = 12),
            // Generic integrity differences without framework attribution.
            RuleSet.RuleDef("rule.hook", category = "HOOK", matchRuleIdPrefixes = listOf("triple.svc_libc", "triple.java_native", "behavior.triple_diff", "integrity.prologue", "integrity.got_", "mem.maps_tampered", "mem.hidden_mapping", "mem.fd_data_adb"), weight = 15),
            // Evidence of concealment.
            RuleSet.RuleDef("rule.anti_detect", category = "ANTI_DETECT_PRESENT", matchRuleIdPrefixes = listOf("mount.too_clean", "prop.area_anomaly", "mount.fstype_cross", "path.shamiko", "app.hma", "path.hma."), weight = 16),
            // Legacy su artifacts.
            RuleSet.RuleDef("rule.su_binary", category = "ROOT_USERSPACE", matchRuleIdPrefixes = listOf("path.su."), weight = 8),

            // Additional rule families.

            // Repackaging and self-integrity.
            RuleSet.RuleDef("rule.repackaged", category = "REPACKAGED", matchRuleIdPrefixes = listOf("selfguard.repackaged_signature", "selfguard.dex_crc", "mem.known_path", "app.lspatch"), weight = 18),

            // Attestation coverage notices carry no attribution.
            RuleSet.RuleDef("rule.attestation_info", category = "ATTESTATION_SPOOF", matchRuleIdPrefixes = listOf("attest.degraded", "attest.rejected"), weight = 6),

            // Attestation failures do not identify which product caused them.
            RuleSet.RuleDef("rule.attestation_integrity", category = "ATTESTATION_SPOOF", matchRuleIdPrefixes = listOf(
                "attest.keybox_revoked", "attest.cross.", "attest.software_backed", "attest.software_root_hardware_claim",
            ), weight = 18),
            RuleSet.RuleDef("rule.trickystore", framework = "trickystore", matchRuleIdPrefixes = listOf("path.trickystore."), weight = 18),

            // Mount and filesystem observations.
            RuleSet.RuleDef("rule.susfs", framework = "susfs", matchRuleIdPrefixes = listOf("mount.fstype_cross", "fs.susfs"), weight = 16),

            // Additional application signatures.
            RuleSet.RuleDef("rule.trustmealready", framework = "trustmealready", matchRuleIdPrefixes = listOf("app.trustmealready"), weight = 12),
            RuleSet.RuleDef("rule.zygiskdetect", framework = "zygiskdetect", matchRuleIdPrefixes = listOf("app.zygiskdetect"), weight = 10),
            RuleSet.RuleDef("rule.vector", framework = "vector", matchRuleIdPrefixes = listOf("app.vector"), weight = 12),
            RuleSet.RuleDef("rule.neozygisk", framework = "neozygisk", matchRuleIdPrefixes = listOf("app.neozygisk"), weight = 12),
            RuleSet.RuleDef("rule.nyazygisk", framework = "nyazygisk", matchRuleIdPrefixes = listOf("app.nyazygisk"), weight = 12),

            // Environment categories.
            RuleSet.RuleDef("rule.frida", category = "INSTRUMENTATION", matchRuleIdPrefixes = listOf("frida.", "path.frida."), weight = 16),
            RuleSet.RuleDef("rule.emulator", category = "EMULATOR", matchRuleIdPrefixes = listOf("emulator.", "battery."), weight = 14),
            RuleSet.RuleDef("rule.virtual_env", category = "VIRTUAL_ENV", matchRuleIdPrefixes = listOf("virtual."), weight = 14),
            RuleSet.RuleDef("rule.network_mitm", category = "NETWORK_MITM", matchRuleIdPrefixes = listOf("network.vpn", "network.proxy", "network.global_proxy"), weight = 8), // The network.vpn prefix also covers owner information.

            // Weak SIM inconsistencies.
            RuleSet.RuleDef("rule.sim_anomaly", category = "SIM_ANOMALY", matchRuleIdPrefixes = listOf("sim.", "geo."), weight = 8),
            RuleSet.RuleDef("rule.automation", category = "AUTOMATION", matchRuleIdPrefixes = listOf("automation.", "input.", "app.appium", "app.test_orchestrator"), weight = 12),
            RuleSet.RuleDef("rule.screenshare", category = "SCREEN_SHARE", matchRuleIdPrefixes = listOf("screenshare.", "app.screenrecorder"), weight = 14),

            // Mock location applications.
            RuleSet.RuleDef("rule.fakegps", category = "GPS_SPOOF", matchRuleIdPrefixes = listOf("app.fakegps"), weight = 10),

            // Virtual camera tools.
            RuleSet.RuleDef("rule.fakecamera", category = "CAMERA_SPOOF", matchRuleIdPrefixes = listOf("app.fakecamera"), weight = 12),

            // Device identity tools.
            RuleSet.RuleDef("rule.deviceidchanger", category = "DEVICE_SPOOF", matchRuleIdPrefixes = listOf("app.deviceidchanger", "app.virtualnet"), weight = 10),

            // Build property inconsistencies.
            RuleSet.RuleDef("rule.pif", framework = "pif", matchRuleIdPrefixes = listOf("prop.build_pair.", "path.pif"), weight = 12),
        ),
    )
}
