package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.SignatureEntries

/**
 * Host-testable parser for Linux mount information.
 */
data class MountEntry(
    val mountId: Long,
    val parentId: Long,
    val dev: Long,
    val root: String,
    val mountPoint: String,
    val mountOpts: List<String>,
    val fstype: String,
    val source: String,
    val superOpts: List<String>,
)

object MountInfoParser {

    /** Skip malformed rows. */
    fun parse(lines: List<String>): List<MountEntry> = lines.mapNotNull { parseLine(it) }

    fun parseLine(line: String): MountEntry? {
        // The separator divides optional mount fields from filesystem data.
        val dash = line.lastIndexOf(" - ")
        if (dash < 0) return null
        val head = line.substring(0, dash).trim()
        val tail = line.substring(dash + 3).trim()
        val headFields = head.split(Regex("\\s+"))
        if (headFields.size < 6) return null
        val tailFields = tail.split(Regex("\\s+"))
        if (tailFields.size < 3) return null
        val ids = headFields[0].toLongOrNull() ?: return null
        val pid = headFields[1].toLongOrNull() ?: return null
        val devParts = headFields[2].split(":")
        val devMajor = devParts.getOrNull(0)?.toLongOrNull() ?: return null
        val devMinor = devParts.getOrNull(1)?.toLongOrNull() ?: return null
        return MountEntry(
            mountId = ids,
            parentId = pid,
            dev = devMajor shl 20 or devMinor,
            root = headFields[3],
            mountPoint = unescape(headFields[4]),
            mountOpts = headFields[5].split(","),
            fstype = tailFields[0],
            source = unescape(tailFields[1]),
            superOpts = tailFields[2].split(","),
        )
    }

    /** Decode the octal escapes used in mount paths. */
    private fun unescape(s: String): String = s
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\134", "\\")
}

private val MODULE_DIRECTORY = Regex("/data/adb/modules/[A-Za-z0-9_][A-Za-z0-9._-]*")
private val ART_COMPILERS = listOf("dex2oat", "dex2oat32", "dex2oat64")
    .associateBy { "/apex/com.android.art/bin/$it" }

/** Check mount patterns and compare device numbers with model baselines. */
class MountAnalyzer(
    private val baselineMountCount: Int? = null,
    private val expectedStDev: Map<String, Long> = emptyMap(),
) {

    fun analyze(
        entries: List<MountEntry>,
        stDevSamples: Map<String, Long> = emptyMap(),
        pathEntries: List<SignatureEntries.PathEntry> = emptyList(),
    ): List<Finding> = buildList {
        // A bind mount may expose a block device as source. The root identifies the backing file.
        val reportedModules = mutableSetOf<String>()
        for (entry in entries) {
            val binary = ART_COMPILERS[entry.mountPoint] ?: continue
            val suffix = "/bin/$binary"
            if (!entry.root.endsWith(suffix)) continue
            val directory = entry.root.removeSuffix(suffix)
            val path = if (directory.startsWith("/adb/modules/")) "/data$directory" else directory
            if (!MODULE_DIRECTORY.matches(path)) continue
            val signature = pathEntries.firstOrNull { it.path == path && it.framework != null } ?: continue
            if (!reportedModules.add(path)) continue
            add(
                Finding(
                    ruleId = "mount.art_compiler.${signature.framework}",
                    collector = CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = signature.category,
                    framework = signature.framework,
                    detail = "ART compiler mounted from the ${signature.framework} module at ${entry.mountPoint}. App injection is unconfirmed.",
                    raw = mapOf("mountPoint" to entry.mountPoint, "pathSignature" to signature.id, "evidence" to "module_art_compiler"),
                ),
            )
        }

        // A directory override alone does not identify the CA issuer or prove traffic interception.
        val caMount = entries.firstOrNull { it.fstype == "tmpfs" && it.mountPoint == CONSCRYPT_CA }
            ?: entries.firstOrNull { it.fstype == "tmpfs" && it.mountPoint == PARTITION_CA }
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
            val opts = e.superOpts.joinToString(",")
            val moduleOverlay = opts.contains("/data/adb")
            val oemStock = !moduleOverlay && (
                e.mountPoint == "/product" || e.mountPoint.startsWith("/product/") ||
                    e.mountPoint == "/oem" || e.mountPoint.startsWith("/oem/")
                )
            when {
                // Module-specific backing directory.
                moduleOverlay -> add(
                    Finding(
                        ruleId = "mount.overlay.${e.mountPoint.hashCode().toUInt()}",
                        collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                        confidence = Confidence.B,
                        category = Finding.Category.ROOT_USERSPACE,
                        framework = inferFramework(e),
                        detail = "overlay mount with /data/adb upperdir: mountPoint=${e.mountPoint}",
                        raw = mapOf("fstype" to e.fstype, "mountPoint" to e.mountPoint, "upperdir" to "data_adb"),
                    ),
                )
                // Allow known vendor customization paths.
                oemStock -> Unit
                // Treat other overlays as weak evidence.
                else -> add(
                    Finding(
                        ruleId = "mount.overlay.${e.mountPoint.hashCode().toUInt()}",
                        collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                        confidence = Confidence.C,
                        category = Finding.Category.ROOT_USERSPACE,
                        framework = inferFramework(e),
                        detail = "overlay mount (no module fingerprint): mountPoint=${e.mountPoint}",
                        raw = mapOf("fstype" to e.fstype, "mountPoint" to e.mountPoint),
                    ),
                )
            }
        }

        // Residual mount paths provide weak evidence.
        entries.filter { it.source.contains("magisk", ignoreCase = true) }.forEach { e ->
            add(
                Finding(
                    ruleId = "mount.source_magisk",
                    collector = com.detectany.core.model.CollectorId.C2_MOUNT,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = "magisk",
                    detail = "Mount source contains magisk: ${e.source} -> ${e.mountPoint}",
                    raw = mapOf("source" to e.source, "mountPoint" to e.mountPoint),
                ),
            )
        }

        // Check the specific subpath rather than the entire ramdisk.
        entries.filter { it.mountPoint.startsWith("/debug_ramdisk/.magisk") }.forEach { e ->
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

        // Compare mount count with a conservative per-model lower bound.
        baselineMountCount?.let { base ->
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

    private fun inferFramework(e: MountEntry): String? = when {
        e.source.contains("magisk", true) || e.superOpts.any { it.contains("magisk", true) } -> "magisk"
        e.mountPoint.contains("/adb/modules", true) -> "ksu"
        else -> null
    }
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
    // Legacy su paths.
    SignatureEntries.PathEntry("path.su.system", "/system/bin/su", null, Confidence.C, Finding.Category.ROOT_USERSPACE),
    SignatureEntries.PathEntry("path.su.system_xbin", "/system/xbin/su", null, Confidence.C, Finding.Category.ROOT_USERSPACE),
    SignatureEntries.PathEntry("path.su.sbin", "/sbin/su", null, Confidence.C, Finding.Category.ROOT_USERSPACE),
)

/** Registered filesystem signatures. */
internal fun defaultFsEntries(): List<SignatureEntries.FilesystemEntry> = listOf(
    // Registration may be absent on some configurations.
    SignatureEntries.FilesystemEntry("fs.susfs", "susfs", "susfs", Confidence.B, Finding.Category.ROOT_KERNEL),
)
