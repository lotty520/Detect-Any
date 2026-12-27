package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.SignatureEntries
import com.detectany.core.nativeplatform.views.*

typealias MountEntry = com.detectany.core.nativeplatform.views.MountEntry
typealias MountInfoParser = com.detectany.core.nativeplatform.views.MountInfoParser
internal val MODULE_DIRECTORY get() = com.detectany.core.nativeplatform.views.MODULE_DIRECTORY

/** APR-FR-002. Pure selection on the complete parsed table. No metadata reads for alternates. */
fun SignatureEntries.MountPair.selectLayout(
    entries: List<MountEntry>,
    complete: Boolean,
    alternates: List<SignatureEntries.MountPair> = emptyList(),
): Finding? {
    return matchingLayout(entries, complete, alternates)?.layoutFinding()
}

internal fun SignatureEntries.MountPair.matchingLayout(
    entries: List<MountEntry>, complete: Boolean, alternates: List<SignatureEntries.MountPair>,
): SignatureEntries.MountPair? {
    if (!complete) return null
    return findIn(entries) ?: alternates.singleOrNull()?.findIn(entries)
}

private fun SignatureEntries.MountPair.findIn(entries: List<MountEntry>) =
    takeIf { matchesMountPair(entries, source, parentPoint, parentType, childPoint, childType) }

internal fun SignatureEntries.MountPair.layoutFinding(): Finding {
    return Finding(
        ruleId = "mount.native_pair",
        collector = CollectorId.C2_MOUNT,
        confidence = Confidence.C,
        category = Finding.Category.ROOT_USERSPACE,
        framework = framework,
        detail = "$source mounts $parentType at $parentPoint and $childType at $childPoint",
        raw = mapOf("source" to source, "mountPoint" to parentPoint, "fstype" to parentType),
    )
}

/** Check mount patterns and compare device numbers with model baselines. */
class MountAnalyzer(
    private val baselineMountCount: Int? = null,
    private val expectedStDev: Map<String, Long> = emptyMap(),
) {

    fun analyze(
        entries: List<MountEntry>,
        stDevSamples: Map<String, Long> = emptyMap(),
        pathEntries: List<SignatureEntries.PathEntry> = emptyList(),
        overlaySources: Map<String, String> = emptyMap(),
        completeSnapshot: Boolean = true,
        onRootMount: (Int, Finding) -> Unit = { _, _ -> },
    ): List<Finding> = analyzeCaptured(entries, stDevSamples, pathEntries, overlaySources, completeSnapshot,
        null, onRootMount)

    internal fun analyzeCaptured(
        entries: List<MountEntry>, stDevSamples: Map<String, Long>, pathEntries: List<SignatureEntries.PathEntry>,
        overlaySources: Map<String, String>, completeSnapshot: Boolean, capture: LayoutCapture?,
        onRootMount: (Int, Finding) -> Unit,
    ): List<Finding> = buildList {
        val verified = if (completeSnapshot) verifiedCompilers(entries) else emptySet()
        val reportedModules = mutableSetOf<String>()
        var anonymousReported = false
        // Prefer a corroborated ABI when two targets belong to the same registered module.
        val compilers = entries.filter { it.isCompilerTarget() }
        for (entry in compilers.sortedByDescending { it.mountId in verified }) {
            val path = entry.compilerModule() ?: continue
            val signature = pathEntries.firstOrNull { it.path == path && it.framework != null }
            val corroborated = entry.mountId in verified
            capture?.compiler(signature, corroborated)
            if (signature != null) {
                if (!reportedModules.add(path)) continue
                add(Finding(
                    ruleId = "mount.art_compiler.${signature.framework}",
                    collector = CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = signature.category,
                    framework = signature.framework,
                    detail = "ART compiler mounted from the ${signature.framework} module at ${entry.mountPoint}. App injection is unconfirmed.",
                    raw = mapOf("mountPoint" to entry.mountPoint, "pathSignature" to signature.id, "evidence" to "module_art_compiler"),
                ))
            } else {
                if (!corroborated || anonymousReported) continue
                anonymousReported = true
                add(Finding(
                    ruleId = "mount.art_data_override",
                    collector = CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = null,
                    detail = "An ART compiler is mounted from a module on the data partition.",
                    raw = mapOf("mountPoint" to entry.mountPoint, "evidence" to "art_data_override"),
                ))
            }
            if (corroborated) onRootMount(lastIndex, last())
        }

        // A directory override alone does not identify the CA issuer or prove traffic interception.
        val caMount = entries.firstOrNull { it.fstype == "tmpfs" && it.mountPoint == CONSCRYPT_CA }
            ?: entries.firstOrNull { it.fstype == "tmpfs" && it.mountPoint == PARTITION_CA }
        capture?.caDirectory = caMount != null
        if (caMount != null) {
            val evidence = mapOf("mountPoint" to caMount.mountPoint, "fstype" to caMount.fstype)
            add(
                Finding(
                    ruleId = "mount.system_ca_tmpfs",
                    collector = CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.NETWORK_MITM,
                    framework = null,
                    detail = "System CA directory mounted on tmpfs at ${caMount.mountPoint}",
                    raw = evidence,
                ),
            )
        }

        // Stock vendor partitions may legitimately use overlayfs. Inspect the backing directories.
        entries.filter { it.fstype == "overlay" }.forEach { e ->
            val provider = overlaySources[e.source]?.takeIf { it.isNotBlank() }
            // Preserve previously reported lookalikes even on OEM partitions, at C only.
            val trace = e.superOpts.any { it.contains("/data/adb") }
            val stockShape = (capture != null || (provider == null && !trace)) && (
                e.mountPoint == "/product" || e.mountPoint.startsWith("/product/") ||
                    e.mountPoint == "/oem" || e.mountPoint.startsWith("/oem/") ||
                    e.isStockSystemOverlay()
                )
            val module = if (trace) e.moduleEvidence() else ModuleEvidence.NONE
            capture?.overlay(e.mountPoint, when {
                provider != null -> LayoutCapture.Source.REGISTERED
                e.hasMagiskSource() -> LayoutCapture.Source.LEGACY
                else -> LayoutCapture.Source.OTHER
            }, when (module) {
                ModuleEvidence.WRITABLE -> LayoutCapture.Layers.WRITABLE
                ModuleEvidence.BACKING -> LayoutCapture.Layers.BACKING
                ModuleEvidence.NONE -> if (trace) LayoutCapture.Layers.TRACE else LayoutCapture.Layers.NONE
            }, stockShape)
            if (provider == null && !trace && stockShape) return@forEach
            val moduleOverlay = module != ModuleEvidence.NONE
            val evidence = buildMap {
                put("fstype", e.fstype)
                put("mountPoint", e.mountPoint)
                if (moduleOverlay) put("upperdir", "data_adb")
                if (provider != null) put("source", e.source)
            }
            add(Finding(
                ruleId = "mount.overlay.${e.mountPoint.hashCode().toUInt()}",
                collector = CollectorId.C2_MOUNT,
                confidence = if (moduleOverlay) Confidence.B else Confidence.C,
                category = Finding.Category.ROOT_USERSPACE,
                // A shared module directory does not identify the mount host.
                framework = provider ?: "magisk".takeIf { e.hasMagiskSource() },
                detail = buildString {
                    append("Overlay mount at ${e.mountPoint}")
                    if (provider != null) append(" with source ${e.source}")
                    if (moduleOverlay) append(" backed by /data/adb")
                },
                raw = evidence,
            ))
            if (provider != null || module == ModuleEvidence.WRITABLE) onRootMount(lastIndex, last())
        }

        // Residual mount paths provide weak evidence.
        entries.filter { it.hasMagiskSource() }.forEach { e ->
            if (capture != null) capture.sourceCount++
            add(
                Finding(
                    ruleId = "mount.source_magisk",
                    collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = "magisk",
                    detail = "Mount source ${e.source} at ${e.mountPoint}",
                    raw = mapOf("source" to e.source, "mountPoint" to e.mountPoint),
                ),
            )
        }

        // Check the specific subpath rather than the entire ramdisk.
        entries.filter { it.mountPoint.startsWith("/debug_ramdisk/.magisk") }.forEach { e ->
            if (capture != null) capture.debugCount++
            add(
                Finding(
                    ruleId = "mount.debug_ramdisk",
                    collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = "magisk",
                    detail = "/debug_ramdisk mount: ${e.mountPoint} (${e.fstype})",
                    raw = mapOf("mountPoint" to e.mountPoint, "fstype" to e.fstype),
                ),
            )
        }

        // Skipped rows invalidate the count, not independent observations on valid rows.
        baselineMountCount?.takeIf { completeSnapshot && entries.isNotEmpty() }?.let { base ->
            if (entries.size < base) {
                add(
                    Finding(
                        ruleId = "mount.too_clean",
                        collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                        confidence = Confidence.B,
                        category = Finding.Category.ANTI_DETECT_PRESENT,
                        framework = null,
                        detail = "Mount count ${entries.size} significantly below same-model baseline $base (hiding-stack suspicion)",
                        raw = mapOf("count" to entries.size.toString(), "baseline" to base.toString()),
                    ),
                )
            }
        }

        // Compare sampled device numbers.
        expectedStDev.forEach { (path, expected) ->
            val actual = stDevSamples[path]
            if (actual != null && actual != expected) {
                add(
                    Finding(
                        ruleId = "mount.stdev_deviation.$path",
                        collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                        // Keep tmpfs differences weak because device numbers can change across
                        // boots.
                        confidence = Confidence.C,
                        category = Finding.Category.ROOT_USERSPACE,
                        framework = null,
                        detail = "st_dev($path)=$actual deviates from baseline $expected (early-boot tmpfs device-number trace)",
                        raw = mapOf("path" to path, "actual" to actual.toString(), "expected" to expected.toString()),
                    ),
                )
            }
        }
    }

    // A module's directory name can contain the name of an unrelated mount provider.
    private fun MountEntry.hasMagiskSource() = source.equals("magisk", ignoreCase = true)

}

/** Bundled path signatures. */
internal fun defaultPathEntries(): List<SignatureEntries.PathEntry> = listOf(
    // Magisk ramdisk entries.
    SignatureEntries.PathEntry("path.debug_ramdisk.magisk", "/debug_ramdisk/.magisk/socket", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
    SignatureEntries.PathEntry("path.debug_ramdisk.socket", "/debug_ramdisk/socket", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
    // Zygisk sockets.
    SignatureEntries.PathEntry("path.zygisk.monitor", "/debug_ramdisk/zygisk/monitor.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.zygisk.zygisk", "/debug_ramdisk/zygisk/zygisk.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.zygisk.dev_cp64", "/dev/zygisk/cp64.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.zygisk.dev_cp32", "/dev/zygisk/cp32.sock", "zygisknext", Confidence.C, Finding.Category.ZYGISK),
    SignatureEntries.PathEntry("path.rezygisk.dir", "/data/adb/rezygisk", "rezygisk", Confidence.C, Finding.Category.ZYGISK),
    // Kernel root manager daemons.
    SignatureEntries.PathEntry("path.ksu.modules", "/data/adb/ksu", "ksu", Confidence.C, Finding.Category.ROOT_KERNEL),
    SignatureEntries.PathEntry("path.apatch.ap", "/data/adb/ap", "apatch", Confidence.C, Finding.Category.ROOT_KERNEL),
    // Legacy Riru entries.
    SignatureEntries.PathEntry("path.riru.dir", "/data/adb/riru", null, Confidence.C, Finding.Category.HOOK),
)

/** Registered filesystem signatures. */
internal fun defaultFsEntries(): List<SignatureEntries.FilesystemEntry> = listOf(
    // Registration may be absent on some configurations.
    SignatureEntries.FilesystemEntry("fs.susfs", "susfs", "susfs", Confidence.B, Finding.Category.ROOT_KERNEL),
)
