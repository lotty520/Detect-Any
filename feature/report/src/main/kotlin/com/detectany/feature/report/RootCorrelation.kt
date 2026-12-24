package com.detectany.feature.report

import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.isAppListEvidence
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence.*
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category.*
import com.detectany.core.model.ScanTier

/** Report-local references only. Nothing here is an extra finding or a scoring input. */
data class RootCorrelation(
    val level: Level,
    val kernel: List<Int>,
    val concealment: List<Int>,
    val traces: List<Int>,
    val mount: List<Int> = emptyList(),
    val mountConfirmed: Boolean = false,
) {
    val evidenceIndices get() = kernel + mount + concealment + traces

    enum class Level { ROOT_AND_HIDE, CONFIRMED, SUSPECTED }
}

/** Only the exact C1/C2 profile below is eligible. Never configured by signature updates. */
internal enum class HybridMountApproval { NONE, ROOT_ONLY, ROOT_AND_ZYGISK }

/**
 * Each key pins rule, detector revision, process ABI and effective protocol digest.
 * Values are independently certified property rules for that protocol. An empty set
 * admits the kernel behavior alone. See ROOT-NFR-004 before adding production entries.
 */
internal class RootPolicy(
    private val admitted: Map<String, Set<String>>,
    private val hybrid: HybridMountApproval = HybridMountApproval.NONE,
) {
    companion object {
        val production = RootPolicy(emptyMap(), HybridMountApproval.NONE)
        private const val TARGET = "/system/etc"
        private val artCompiler = Regex("""/apex/com\.android\.art/bin/dex2oat(32|64)?""")
        private val targetRule = "mount.overlay.${TARGET.hashCode().toUInt()}"
        private val protocol = Regex("""behavior\.(ksu|apatch)_supercall:1:(arm64-v8a|armeabi-v7a):[0-9a-f]{64}""")
        private val overlay = Regex("""mount\.overlay\.[0-9]+""")
    }

    fun evaluate(report: DetectionEngine.ScanReport): RootCorrelation? {
        if (report.tier == ScanTier.L1 || !report.coverage.planValid) return null
        val counts = report.collectorResults.groupingBy { it.collector }.eachCount()
        val kernels = mutableMapOf<Int, String>()
        val properties = mutableMapOf<Int, String>()
        val mismatches = mutableListOf<Int>()
        val traces = mutableListOf<Int>()
        val modules = mutableListOf<Int>()
        val targets = mutableListOf<Int>()
        var offset = 0
        for (result in report.collectorResults) {
            val start = offset
            offset += result.findings.size
            val id = result.collector
            if (counts[id] != 1 || result.status == CollectorResult.Status.BLOCKED) continue
            val row = report.coverage.collectors.singleOrNull { it.id == id } ?: continue
            if (row.status.name != result.status.name) continue
            for ((local, f) in result.findings.withIndex()) {
                if (f.collector != id || f.isAppListEvidence) continue
                val index = start + local
                val mark = result.meta["root.$local"]
                when (id) {
                    C1_PATH -> when {
                        f.ruleId.startsWith("path.su.") && f.ruleId.length > 8 &&
                            f.confidence == C && f.category == ROOT_USERSPACE && f.framework == null &&
                            f.raw["path"]?.substringAfterLast('/') == "su" -> traces += index
                        f.verifiedModule(mark) -> modules += index
                    }
                    C2_MOUNT -> if (f.eligibleMount(mark, result.meta)) {
                        traces += index
                        if (f.verifiedOverlay(result.meta)) targets += index
                    }
                    C3_PROPERTY -> when {
                        f.ruleId == "prop.verified_boot_lie" && f.category == ANTI_DETECT_PRESENT &&
                            f.confidence == A && f.framework == null &&
                            f.raw["vbs"] == "green".hashCode().toString() -> mismatches += index
                        f.eligibleProperty(mark) -> properties[index] = f.ruleId
                    }
                    C8_BEHAVIOR -> if (mark != null && f.eligibleKernel(mark, result.meta)) {
                        if (mark in admitted) kernels[index] = mark else traces += index
                    }
                    else -> Unit
                }
            }
        }
        // A filesystem type check corroborates its own mount. It is never a third finding.
        val mount = if (modules.size == 1 && targets.size == 1) {
            traces.remove(targets.single())
            listOf(modules.single(), targets.single()).sorted()
        } else emptyList()
        val confirmed = mount.isNotEmpty() && hybrid != HybridMountApproval.NONE
        val hidden = mutableListOf<Int>()
        val allowed = kernels.values.flatMapTo(mutableSetOf()) { admitted.getValue(it) }
        if (confirmed && hybrid == HybridMountApproval.ROOT_AND_ZYGISK) allowed += "prop.zygisk_denylists"
        for ((index, rule) in properties) {
            if (mismatches.isNotEmpty() && rule in allowed) hidden += index else traces += index
        }
        if (hidden.isNotEmpty()) hidden += mismatches
        val level = when {
            hidden.isNotEmpty() -> RootCorrelation.Level.ROOT_AND_HIDE
            confirmed || kernels.isNotEmpty() -> RootCorrelation.Level.CONFIRMED
            mount.isNotEmpty() || traces.isNotEmpty() -> RootCorrelation.Level.SUSPECTED
            else -> return null
        }
        return RootCorrelation(level, kernels.keys.toList(), hidden.sorted(), traces.sorted(), mount, confirmed)
    }

    // ROOT-FR-009 revision 1. Pin identities as well as per-position collector provenance.
    private fun Finding.verifiedModule(mark: String?) =
        mark == ruleId && ruleId == "path.hybridmount.module_dir" && confidence == C &&
            category == ROOT_KERNEL && framework == "hybridmount" && raw["path"] == "/sys/module/hybridmount"

    private fun Finding.verifiedOverlay(meta: Map<String, String>) =
        ruleId == targetRule && raw["mountPoint"] == TARGET && framework == "apatch" &&
            raw["source"] == "APatch" && raw["statfs"] == "match" && meta["systemEtcStatfs"] == "match"

    private fun Finding.eligibleMount(mark: String?, meta: Map<String, String>): Boolean = when {
        ruleId == "mount.devpts_shape" -> mark == ruleId && meta["devptsShape"] == "match" &&
            category == ROOT_USERSPACE && confidence == C && framework == null &&
            raw["evidence"] == "separate_devpts"
        ruleId == "mount.overlay_view" -> mark == ruleId && meta["overlayView"] == "match" &&
            category == ROOT_USERSPACE && confidence == C && !framework.isNullOrBlank() &&
            !raw["source"].isNullOrBlank() && raw["mountPoint"] == TARGET && raw["fstype"] == "overlay"
        ruleId == "mount.art_data_override" || ruleId.startsWith("mount.art_compiler.") ->
            mark == ruleId && confidence == C && artCompiler.matches(raw["mountPoint"].orEmpty()) &&
                when (raw["evidence"]) {
                    "art_data_override" -> ruleId == "mount.art_data_override" && framework == null &&
                        category == ROOT_USERSPACE
                    "module_art_compiler" -> !framework.isNullOrBlank() && ruleId == "mount.art_compiler.$framework" &&
                        !raw["pathSignature"].isNullOrBlank()
                    else -> false
                }
        ruleId == "mount.native_pair" -> mark == ruleId && category == ROOT_USERSPACE &&
            confidence == C && !framework.isNullOrBlank() && !raw["source"].isNullOrBlank() &&
            !raw["fstype"].isNullOrBlank() && raw["mountPoint"]?.startsWith('/') == true
        ruleId == "fs.susfs" -> category == ROOT_KERNEL && confidence == B &&
            framework == "susfs" && raw["fsName"] == "susfs"
        overlay.matches(ruleId) && mark == ruleId && category == ROOT_USERSPACE && raw["fstype"] == "overlay" ->
            (confidence == B && raw["upperdir"] == "data_adb") ||
                (confidence in setOf(B, C) && !framework.isNullOrBlank() && !raw["source"].isNullOrBlank())
        else -> false
    }

    private fun Finding.eligibleProperty(mark: String?): Boolean {
        if (mark != ruleId || category != ROOT_USERSPACE || confidence != B) return false
        return when (ruleId) {
            "prop.zygisk_denylists" -> framework == "zygisknext" && raw["key"] == "ro.zygisk.denylists"
            "prop.magisk_version" -> framework == "magisk" && raw["key"] == "ro.magisk.version"
            else -> false
        }
    }

    private fun Finding.eligibleKernel(mark: String, meta: Map<String, String>): Boolean {
        if (category != ROOT_KERNEL || confidence != B || !protocol.matches(mark) ||
            mark.substringBefore(':') != ruleId) return false
        return when (ruleId) {
            "behavior.ksu_supercall" -> framework == "ksu" && raw["fd"] == "anon_inode:[ksu_driver]" &&
                raw["errno"] == "0" && raw["ret"]?.toLongOrNull()?.let {
                    it >= 0 && meta["ksuRet"] == "ret=$it;errno=0"
                } == true
            "behavior.apatch_supercall" -> framework == "apatch" && meta["apd.outcome"] == "MATCH" &&
                meta["apd.abi"] == "arm64-v8a" && mark.startsWith("$ruleId:1:arm64-v8a:") &&
                meta["apatchErrno"] == "0" && raw["ret"]?.toLongOrNull(16)?.let {
                    it > 0 && it.toString() == meta["apatchRet"]
                } == true
            else -> false
        }
    }
}
