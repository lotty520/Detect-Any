package com.detectany.collectors.props

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.ObservedRound
import com.detectany.core.model.ScanInput
import com.detectany.core.model.SignatureEntries
import com.detectany.core.nativeplatform.SystemPropertiesBridge

/**
 * C3 examines property values, consistency and storage gaps.
 */
class PropertyCollector @JvmOverloads constructor(
    private val props: () -> Map<String, String> = { SystemPropertiesBridge().list() },
    private val areaScanner: () -> List<PropertyAreaFile> = { scanPropertyArea() },
    private val signatureEntries: List<SignatureEntries.PropertyEntry> = defaultPropertyEntries(),
    private val directReader: ((String) -> String?)? = null,
) : Collector {

    override val id: CollectorId = CollectorId.C3_PROPERTY

    /** Inject direct reads in host tests. */
    private fun nativePropGet(key: String): String? =
        runCatching {
            if (directReader != null) directReader.invoke(key)
            else com.detectany.core.nativeplatform.PropJni.propGet(key)
        }.getOrNull()

    /** Inputs for property storage checks. */
    data class PropertyAreaFile(val name: String, val size: Long, val readable: Boolean, val ownerUid: Int?)

    override fun collect(input: ScanInput): CollectorResult = collectRound(input, null)

    fun observeFull(expected: List<SignatureEntries.PropertyEntry>): ObservedRound<FullPropertyObservation> {
        require(expected == signatureEntries && expected.size <= 64)
        return ObservedRound(this) { input ->
            val facts = FullPropertyObservation()
            val result = collectRound(input, facts)
            result to facts.takeIf { result.status == CollectorResult.Status.OK && it.areas.size <= 64 }
        }
    }

    private fun collectRound(input: ScanInput, facts: FullPropertyObservation?): CollectorResult = try {
        // Use targeted reads for L1 and full enumeration at higher tiers.
        val map = if (input.tier == com.detectany.core.model.ScanTier.L1) {
            l1DirectReadMap()
        } else {
            props()
        }
        val areaFindings = if (input.tier == com.detectany.core.model.ScanTier.L1) {
            emptyList()
        } else {
            PropertyAnalyzer.analyzeArea(areaScanner(), facts)
        }
        val propertyFindings = PropertyAnalyzer.analyzeRound(map, signatureEntries, ::nativePropGet, facts)
        val findings = propertyFindings + areaFindings
        val exactKeys = signatureEntries.groupBy { it.id }.mapValues { it.value.singleOrNull()?.keyPrefix }
        val meta = mutableMapOf("count" to map.size.toString())
        propertyFindings.forEachIndexed { index, finding ->
            val key = finding.raw["key"] ?: return@forEachIndexed
            if (key == exactKeys[finding.ruleId] && key in map) meta["root.$index"] = finding.ruleId
        }
        CollectorResult(
            collector = id,
            status = CollectorResult.Status.OK,
            findings = findings,
            meta = meta,
        )
    } catch (e: Throwable) {
        CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
    }

    /** Include exact signature keys and boot state keys. */
    private fun l1DirectReadMap(): Map<String, String> = buildMap {
        quickKeys(signatureEntries).forEach { k -> nativePropGet(k)?.let { put(k, it) } }
    }

    companion object {
        fun quickKeys(entries: List<SignatureEntries.PropertyEntry>): Set<String> = buildSet {
            add("ro.boot.verifiedbootstate")
            entries.forEach { if (!it.keyPrefix.startsWith("init.svc.")) add(it.keyPrefix) }
            PropertyAnalyzer.PIF_PAIRS.forEach { (_, main, mirror) ->
                add(main)
                add(mirror)
            }
        }

        /** Native metadata describing property storage. */
        internal fun scanPropertyArea(): List<PropertyAreaFile> {
            val dir = java.io.File("/dev/__properties__")
            val files = dir.listFiles() ?: return emptyList()
            return files.map { f ->
                PropertyAreaFile(name = f.name, size = f.length(), readable = f.canRead(), ownerUid = null)
            }
        }
    }
}

/** Keep analysis independent of JNI. */
object PropertyAnalyzer {

    /**
     * Compare build values across partitions.
     */
    internal val PIF_PAIRS: List<Triple<String, String, String>> = listOf(
        Triple("prop.build_pair.fingerprint", "ro.build.fingerprint", "ro.bootimage.build.fingerprint"),
        Triple("prop.build_pair.incremental", "ro.build.version.incremental", "ro.vendor.build.version.incremental"),
        Triple("prop.build_pair.tags", "ro.build.tags", "ro.bootimage.build.tags"),
        Triple("prop.build_pair.model", "ro.product.model", "ro.vendor.product.model"),
        Triple("prop.build_pair.device", "ro.product.device", "ro.vendor.product.device"),
        Triple("prop.build_pair.brand", "ro.product.brand", "ro.vendor.product.brand"),
    )

    /** Stock firmware may disagree across partitions. Keep these findings weak. */
    internal val PIF_PAIRS_C_GRADE = setOf(
        "prop.build_pair.model", "prop.build_pair.device", "prop.build_pair.brand",
        "prop.build_pair.fingerprint", "prop.build_pair.incremental", "prop.build_pair.tags",
    )


    /**
     * @param directRead Optional direct lookup. Host tests must not call JNI.
     */
    fun analyze(
        map: Map<String, String>,
        entries: List<SignatureEntries.PropertyEntry>,
        directRead: (String) -> String? = { null },
    ): List<Finding> = analyzeRound(map, entries, directRead, null)

    internal fun analyzeRound(
        map: Map<String, String>,
        entries: List<SignatureEntries.PropertyEntry>,
        directRead: (String) -> String?,
        facts: FullPropertyObservation?,
    ): List<Finding> = buildList {
        for (entry in entries) {
            // Apply prefix and value conditions together.
            val valueCond = entry.valueContains
            // A missing value constraint permits any matching key.
            val hit = map.entries.firstOrNull {
                it.key.startsWith(entry.keyPrefix) &&
                    (valueCond == null || it.value.contains(valueCond))
            }
            facts?.predicates?.add(hit != null)
            // For residual keys the value may be immaterial.
            if (hit == null && entry.keyPrefix.startsWith("ro.") && valueCond == null) {
                // Exact read-only property matches.
                val exact = map[entry.keyPrefix]
                if (exact != null) {
                    add(
                        Finding(
                            ruleId = entry.id,
                            collector = CollectorId.C3_PROPERTY,
                            confidence = entry.confidence,
                            category = entry.category,
                            framework = entry.framework,
                            detail = "Residual property present: ${entry.keyPrefix}=$exact (root-framework residue)",
                            raw = mapOf("key" to entry.keyPrefix.hashCode().toString()),
                        ),
                    )
                    continue
                }
            }
            if (hit != null) {
                add(
                    Finding(
                        ruleId = entry.id,
                        collector = CollectorId.C3_PROPERTY,
                        confidence = entry.confidence,
                        category = entry.category,
                        framework = entry.framework,
                        detail = "Property hit ${hit.key}=${hit.value}",
                        raw = mapOf("key" to hit.key, "valueHash" to hit.value.hashCode().toString()),
                    ),
                )
            }
        }

        // Cross-check build identity across sources.
        for ((id, mainKey, mirrorKey) in PIF_PAIRS) {
            // Some vendors omit keys from enumeration. Try the direct reader.
            val main = map[mainKey] ?: directRead(mainKey)
            val mirror = map[mirrorKey] ?: directRead(mirrorKey)
            facts?.pairs?.add(when {
                main.isNullOrEmpty() || mirror.isNullOrEmpty() -> 0
                main == mirror -> 1
                else -> 2
            })
            if (!main.isNullOrEmpty() && !mirror.isNullOrEmpty() && main != mirror) {
                add(
                    Finding(
                        ruleId = id,
                        collector = CollectorId.C3_PROPERTY,
                        confidence = if (id in PIF_PAIRS_C_GRADE) Confidence.C else Confidence.B,
                        category = Finding.Category.ATTESTATION_SPOOF,
                        framework = "pif",
                        detail = "Paired property mismatch: $mainKey != $mirrorKey (Build spoofing trace)",
                        raw = mapOf("mainHash" to main.hashCode().toString(), "mirrorHash" to mirror.hashCode().toString()),
                    ),
                )
            }
        }

        // Boot properties can be missing from the snapshot.
        val vbs = directRead("ro.boot.verifiedbootstate") ?: map["ro.boot.verifiedbootstate"]
        facts?.boot = when (vbs) { null -> 0; "green" -> 1; else -> 2 }
        facts?.debug = map["ro.debuggable"] == "1"
        facts?.testKeys = map["ro.build.tags"]?.contains("test-keys") == true
        if (vbs == "green") {
            val zygiskResidual = map.keys.any { it.startsWith("ro.zygisk.") }
            val magiskResidual = map.keys.any { it.startsWith("ro.magisk.") || it.startsWith("init.svc.magisk") }
            facts?.residue = zygiskResidual || magiskResidual
            if (zygiskResidual || magiskResidual) {
                add(
                    Finding(
                        ruleId = "prop.verified_boot_lie",
                        collector = CollectorId.C3_PROPERTY,
                        confidence = Confidence.A, // Look for contradictory verified boot evidence.
                        category = Finding.Category.ANTI_DETECT_PRESENT,
                        framework = null,
                        detail = "Verified boot claims green but root-framework residual properties exist — properties forged (deep-hiding signature)",
                        raw = mapOf("vbs" to vbs.hashCode().toString()),
                    ),
                )
            }
        }

        // Check the debug property in context.
        if (map["ro.debuggable"] == "1") {
            add(
                Finding(
                    ruleId = "prop.debuggable",
                    collector = CollectorId.C3_PROPERTY,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = null,
                    detail = "ro.debuggable=1 (engineering/debug build signature)",
                    raw = mapOf("key" to "ro.debuggable", "valueHash" to "1".hashCode().toString()),
                ),
            )
        }
        if ((map["ro.build.tags"] ?: "").contains("test-keys")) {
            add(
                Finding(
                    ruleId = "prop.test_keys",
                    collector = CollectorId.C3_PROPERTY,
                    confidence = Confidence.C,
                    category = Finding.Category.ROOT_USERSPACE,
                    framework = null,
                    detail = "ro.build.tags contains test-keys (self-built ROM signature)",
                    raw = mapOf("key" to "ro.build.tags", "valueHash" to (map["ro.build.tags"] ?: "").hashCode().toString()),
                ),
            )
        }
    }

    /**
     * Ignore inaccessible storage when checking for empty property areas.
     */
    fun analyzeArea(files: List<PropertyCollector.PropertyAreaFile>): List<Finding> = analyzeArea(files, null)

    internal fun analyzeArea(
        files: List<PropertyCollector.PropertyAreaFile>, facts: FullPropertyObservation?,
    ): List<Finding> = buildList {
        files.filter { !it.readable || it.size == 0L }.forEach { f ->
            facts?.area(f)
            add(
                Finding(
                    ruleId = "prop.area_anomaly.${f.name.hashCode().toUInt()}",
                    collector = CollectorId.C3_PROPERTY,
                    confidence = Confidence.B,
                    category = Finding.Category.ANTI_DETECT_PRESENT,
                    framework = null,
                    detail = "Property-area file anomaly: ${f.name} readable=${f.readable} size=${f.size} (resetprop trace pattern)",
                    raw = mapOf("name" to f.name, "readable" to f.readable.toString(), "size" to f.size.toString()),
                ),
            )
        }
    }
}

internal fun defaultPropertyEntries(): List<SignatureEntries.PropertyEntry> = listOf(
    // Service property family.
    SignatureEntries.PropertyEntry("prop.init_svc_magisk", "init.svc.magisk", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
    SignatureEntries.PropertyEntry("prop.magisk_version", "magisk.version", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
    SignatureEntries.PropertyEntry("prop.persist_magisk_hide", "persist.magisk.hide", "magisk", Confidence.C, Finding.Category.ROOT_USERSPACE),
    // Require the configured loader value. The default zero is legitimate.
    SignatureEntries.PropertyEntry("prop.riru_bridge", "ro.dalvik.vm.native.bridge", null, Confidence.C, Finding.Category.HOOK, valueContains = "libriruloader"),
)
