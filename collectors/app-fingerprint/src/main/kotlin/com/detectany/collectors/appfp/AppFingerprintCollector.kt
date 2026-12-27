package com.detectany.collectors.appfp

import android.content.Context
import com.detectany.core.nativeplatform.views.AppViews
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.model.SignatureEntries
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean

/** A missing query result does not establish absence. Unconfirmed content includes unreadable APKs. */
enum class AppRelation {
    NOT_OBSERVED, VISIBLE, PIN_UNAVAILABLE, PIN_DIFFERENT, PIN_EQUAL, CONTENT_UNCONFIRMED, CONTENT_PRESENT,
}

private fun relation(
    entry: SignatureEntries.AppEntry, cert: String?, present: Set<String>,
): AppRelation = when {
    entry.certPins.isNotEmpty() -> when {
        cert == null -> AppRelation.PIN_UNAVAILABLE
        entry.certPins.any { it.equals(cert, ignoreCase = true) } -> AppRelation.PIN_EQUAL
        else -> AppRelation.PIN_DIFFERENT
    }
    entry.dexStrings.isEmpty() -> AppRelation.VISIBLE
    entry.dexStrings.any { it in present } -> AppRelation.CONTENT_PRESENT
    else -> AppRelation.CONTENT_UNCONFIRMED
}

/**
 * C5 checks visible packages against signing certificates and APK contents.
 */
class AppFingerprintCollector(
    private val packageQuery: (String) -> PackageHit? = { null },
    private val apkStringProbe: (String, List<String>) -> Set<String> = { _, _ -> emptySet() },
    private val entries: List<SignatureEntries.AppEntry> = emptyList(),
) : Collector {

    /** Observations for one package. */
    data class PackageHit(val installed: Boolean, val certSha256Hex: String?, val baseApkPath: String?)

    override val id: CollectorId = CollectorId.C5_APP_FINGERPRINT

    enum class State { UNCONFIGURED, COMPLETE, FAILED }
    class Observation internal constructor(val state: State, val relations: List<AppRelation>)

    fun observeOnce(expected: List<SignatureEntries.AppEntry>): Observed {
        require(expected.size <= 64 && entries == expected)
        return Observed(entries.map {
            it.copy(packageNames = it.packageNames.toList(), certPins = it.certPins.toList(), dexStrings = it.dexStrings.toList())
        })
    }

    inner class Observed internal constructor(private val snapshot: List<SignatureEntries.AppEntry>) : Collector {
        override val id = this@AppFingerprintCollector.id
        private val started = AtomicBoolean()
        @Volatile var observation: Observation? = null
            private set

        override fun collect(input: ScanInput): CollectorResult {
            if (!started.compareAndSet(false, true)) return CollectorResult(id, CollectorResult.Status.BLOCKED)
            if (input.tier != ScanTier.L2 || entries != snapshot) return this@AppFingerprintCollector.collect(input)
            val rows = ArrayList<AppRelation>(snapshot.size)
            val result = collectRound(snapshot, rows)
            observation = when {
                result.status == CollectorResult.Status.BLOCKED -> Observation(State.FAILED, emptyList())
                snapshot.isEmpty() -> Observation(State.UNCONFIGURED, emptyList())
                else -> Observation(State.COMPLETE, Collections.unmodifiableList(rows))
            }
            return result
        }
    }

    override fun collect(input: ScanInput): CollectorResult = collectRound(entries, null)

    private fun collectRound(
        targets: List<SignatureEntries.AppEntry>, rows: MutableList<AppRelation>?,
    ): CollectorResult = try {
        val findings = mutableListOf<Finding>()
        for (entry in targets) {
            // Check package visibility before reading the APK.
            val hit = entry.packageNames.asSequence()
                .mapNotNull { name -> packageQuery(name)?.takeIf { it.installed }?.let { name to it } }
                .firstOrNull()
            if (hit == null) {
                rows?.add(AppRelation.NOT_OBSERVED)
                continue
            }
            // Compare pins first and scan only relevant content markers.
            val present = if (entry.certPins.isEmpty() && entry.dexStrings.isNotEmpty()) {
                apkStringProbe(hit.second.baseApkPath ?: "", entry.dexStrings)
            } else {
                emptySet()
            }
            val fact = relation(entry, hit.second.certSha256Hex, present)
            rows?.add(fact)
            AppFingerprintMatcher.match(entry, hit.first, fact)
                ?.let { findings.add(it) }
        }
        CollectorResult(
            collector = id, status = CollectorResult.Status.OK, findings = findings,
            meta = mapOf("appFingerprints" to if (targets.isEmpty()) "not configured" else targets.size.toString()),
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    companion object {
        /** Production PackageManager adapter with injectable signature entries. */
        fun fromContext(
            context: Context,
            entries: List<SignatureEntries.AppEntry> = emptyList(),
        ): AppFingerprintCollector {
            val pm = context.packageManager
            return AppFingerprintCollector({ name ->
                runCatching { AppViews.query(pm, name, signing = true) }.getOrNull()?.let {
                    PackageHit(true, it.cert, it.path)
                }
            }, ::scanApkStrings, entries)
        }

        internal fun scanApkStrings(apkPath: String, probes: List<String>): Set<String> =
            runCatching { AppViews.scan(apkPath, probes) }.getOrDefault(emptySet())
    }
}

/** Pure matcher for host tests. */
object AppFingerprintMatcher {

    fun match(
        entry: SignatureEntries.AppEntry,
        packageName: String,
        certSha256Hex: String?,
        presentStrings: Set<String>,
    ): Finding? = match(entry, packageName, relation(entry, certSha256Hex, presentStrings))

    internal fun match(
        entry: SignatureEntries.AppEntry, packageName: String, fact: AppRelation,
    ): Finding? {
        if (fact == AppRelation.NOT_OBSERVED) return null
        val verifiedGrade = if (entry.confidence == Confidence.C) Confidence.C else Confidence.B
        // A pinned package requires a matching certificate. A reused package name is insufficient.
        if (entry.certPins.isNotEmpty()) {
            if (fact == AppRelation.PIN_EQUAL) {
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
            if (fact == AppRelation.CONTENT_PRESENT) {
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
