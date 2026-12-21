package com.detectany.collectors.appfp

import android.content.Context
import android.content.pm.PackageManager
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.SignatureEntries
import java.security.MessageDigest

/**
 * C5 checks visible packages against signing certificates and APK contents.
 */
class AppFingerprintCollector(
    private val packageQuery: (String) -> PackageHit? = { null },
    private val apkStringProbe: (String, List<String>) -> Set<String> = { _, _ -> emptySet() },
    private val entries: List<SignatureEntries.AppEntry> = defaultAppEntries(),
) : Collector {

    /** Observations for one package. */
    data class PackageHit(val installed: Boolean, val certSha256Hex: String?, val baseApkPath: String?)

    override val id: CollectorId = CollectorId.C5_APP_FINGERPRINT

    override fun collect(input: ScanInput): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        for (entry in entries) {
            // Check package visibility before reading the APK.
            val hit = entry.packageNames.asSequence()
                .mapNotNull { name -> packageQuery(name)?.takeIf { it.installed }?.let { name to it } }
                .firstOrNull() ?: continue
            // Compare pins first and scan only relevant content markers.
            val present = if (entry.certPins.isEmpty() && entry.dexStrings.isNotEmpty()) {
                apkStringProbe(hit.second.baseApkPath ?: "", entry.dexStrings)
            } else {
                emptySet()
            }
            AppFingerprintMatcher.match(entry, hit.first, hit.second.certSha256Hex, present)
                ?.let { findings.add(it) }
        }
        CollectorResult(collector = id, status = CollectorResult.Status.OK, findings = findings)
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    companion object {
        /** Production PackageManager adapter with injectable signature entries. */
        fun fromContext(
            context: Context,
            entries: List<SignatureEntries.AppEntry> = defaultAppEntries(),
        ): AppFingerprintCollector {
            val pm = context.packageManager
            val query: (String) -> PackageHit? = { name ->
                runCatching {
                    // Select the signing interface by API level.
                    val info = if (android.os.Build.VERSION.SDK_INT >= 28) {
                        pm.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES)
                    } else {
                        @Suppress("DEPRECATION") pm.getPackageInfo(name, PackageManager.GET_SIGNATURES)
                    }
                    // Keep the two certificate paths separate. Reading legacy fields on newer
                    // Android can silently lose matches.
                    val cert = if (android.os.Build.VERSION.SDK_INT >= 28) {
                        info.signingInfo?.apkContentsSigners?.firstOrNull()
                    } else {
                        @Suppress("DEPRECATION") info.signatures?.firstOrNull()
                    }
                    PackageHit(
                        installed = true,
                        certSha256Hex = cert?.let { sig ->
                            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
                        },
                        baseApkPath = info.applicationInfo?.sourceDir,
                    )
                }.getOrNull()
            }
            val probe: (String, List<String>) -> Set<String> = { apkPath, probes ->
                // Stream 64 KB blocks and retain enough overlap for markers crossing a boundary.
                scanApkStrings(apkPath, probes)
            }
            return AppFingerprintCollector(query, probe, entries)
        }

        /** Collect the markers used by active entries. */
        private const val CHUNK = 64 * 1024

        /** Remember each match and stop once all requested markers are present. */
        internal fun scanApkStrings(apkPath: String, probes: List<String>): Set<String> = runCatching {
            val f = java.io.File(apkPath)
            if (!f.isFile || probes.isEmpty()) return@runCatching emptySet<String>()
            val maxLen = probes.maxOf { it.length }
            val found = mutableSetOf<String>()
            java.io.BufferedInputStream(java.io.FileInputStream(f), CHUNK).use { input ->
                var tail = ByteArray(0)
                val buf = ByteArray(CHUNK)
                while (found.size < probes.size) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    // ISO-8859-1 maps each byte to one character across the overlap window.
                    val window = tail + buf.copyOf(n)
                    val wtxt = String(window, Charsets.ISO_8859_1)
                    for (p in probes) {
                        if (p !in found && wtxt.contains(p)) found += p
                    }
                    tail = window.copyOfRange(maxOf(0, window.size - (maxLen - 1)), window.size)
                }
            }
            found
        }.getOrDefault(emptySet())
    }
}

/** Pure matcher for host tests. */
object AppFingerprintMatcher {

    fun match(
        entry: SignatureEntries.AppEntry,
        packageName: String,
        certSha256Hex: String?,
        presentStrings: Set<String>,
    ): Finding? {
        val verifiedGrade = if (entry.confidence == Confidence.C) Confidence.C else Confidence.B
        // A pinned package requires a matching certificate. A reused package name is insufficient.
        if (entry.certPins.isNotEmpty()) {
            if (certSha256Hex != null && entry.certPins.any { it.equals(certSha256Hex, ignoreCase = true) }) {
                return Finding(
                    ruleId = entry.id,
                    collector = CollectorId.C5_APP_FINGERPRINT,
                    confidence = verifiedGrade,
                    category = entry.category,
                    framework = entry.framework,
                    detail = "Manager package hit (cert-pinned): $packageName",
                    raw = mapOf("package" to packageName, "pinned" to "true"),
                )
            }
            return null
        }
        // Content corroborates a package match up to the configured grade.
        if (entry.dexStrings.isNotEmpty()) {
            if (entry.dexStrings.any { it in presentStrings }) {
                return Finding(
                    ruleId = entry.id,
                    collector = CollectorId.C5_APP_FINGERPRINT,
                    confidence = verifiedGrade,
                    category = entry.category,
                    framework = entry.framework,
                    detail = "Package + content fingerprint double hit: $packageName (any probe present: ${entry.dexStrings.joinToString("+")})",
                    raw = mapOf("package" to packageName, "probes" to entry.dexStrings.joinToString(",")),
                )
            }
            return Finding(
                ruleId = entry.id,
                collector = CollectorId.C5_APP_FINGERPRINT,
                confidence = Confidence.C,
                category = entry.category,
                framework = entry.framework,
                detail = "Exact package hit but content probes missed: $packageName (fully-compressed APK or impersonating name — C-grade, not conclusive)",
                raw = mapOf("package" to packageName, "contentVerified" to "false"),
            )
        }
        // Package names alone are weak evidence.
        return Finding(
            ruleId = entry.id,
            collector = CollectorId.C5_APP_FINGERPRINT,
            confidence = Confidence.C,
            category = entry.category,
            framework = entry.framework,
            detail = "Package name hit: $packageName",
            raw = mapOf("package" to packageName),
        )
    }
}

internal fun defaultAppEntries(): List<SignatureEntries.AppEntry> = listOf(
    // Magisk 31.1 restored the standard package name.
    SignatureEntries.AppEntry(
        id = "app.magisk",
        packageNames = listOf("com.topjohnwu.magisk"),
        dexStrings = listOf("com.topjohnwu.magisk", "libmagisk"),
        framework = "magisk",
        confidence = Confidence.B,
        category = Finding.Category.ROOT_USERSPACE,
    ),
    // KernelSU package names can vary by build.
    SignatureEntries.AppEntry(
        id = "app.ksu",
        packageNames = listOf("me.weishu.kernelsu", "me.weishu.kernelsu.pr"),
        dexStrings = listOf("me.weishu.kernelsu", "ksu_driver"),
        framework = "ksu",
        confidence = Confidence.B,
        category = Finding.Category.ROOT_KERNEL,
    ),
    // KernelSU-Next variants may require content evidence.
    SignatureEntries.AppEntry(
        id = "app.ksunext",
        packageNames = listOf("com.rifsxd.ksunext"),
        dexStrings = listOf("com.rifsxd.ksunext", "KernelSU"),
        framework = "ksunext",
        confidence = Confidence.B,
        category = Finding.Category.ROOT_KERNEL,
    ),
    // SukiSU variants can retain characteristic library names.
    SignatureEntries.AppEntry(
        id = "app.sukisu",
        packageNames = listOf("com.sukisu.ultra", "io.sukisu.ultra", "com.sukisu.zako"),
        dexStrings = listOf("sukisu", "KernelSU"),
        framework = "sukisu",
        confidence = Confidence.B,
        category = Finding.Category.ROOT_KERNEL,
    ),
    // APatch manager visibility varies.
    SignatureEntries.AppEntry(
        id = "app.apatch",
        packageNames = listOf("me.bmax.apatch"),
        dexStrings = listOf("me.bmax.apatch", "superkey"),
        framework = "apatch",
        confidence = Confidence.B,
        category = Finding.Category.ROOT_KERNEL,
    ),
)
