package com.detectany.data.signature

import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.SignatureEntries
import com.detectany.core.model.SupercallSpec
import kotlinx.serialization.json.Json

/**
 * Bundled offline baseline. Consumers should use the current store snapshot after updates.
 */
object BundledSignatureDb {

    val json: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = false
    }

    private const val RESOURCE = "/com/detectany/signatures/bundled.json"

    val db: SignatureDb by lazy {
        loadResource(BundledSignatureDb::class.java.getResourceAsStream(RESOURCE))
    }

    internal fun loadResource(input: java.io.InputStream?): SignatureDb {
        val source = checkNotNull(input) { "Missing bundled signature resource $RESOURCE" }
        val baseline = source.bufferedReader(Charsets.UTF_8).use {
            json.decodeFromString(SignatureDb.serializer(), it.readText())
        }
        baseline.validationError()?.let { error("$RESOURCE: $it") }
        return baseline
    }

    private fun SignatureDb.MountPair.entry() =
        SignatureEntries.MountPair(source, framework, parentPoint, parentType, childPoint, childType)

    /** Build collector views with the applicable version filters. */
    fun toEntries(db: SignatureDb = this.db): SignatureEntries = SignatureEntries(
        mountChecks = db.mountChecks?.let {
            SignatureEntries.MountChecks(it.devpts, it.overlaySource)
        },
        mountPair = db.mountPair?.entry(),
        mountPairAlternates = db.mountPairAlternates.items.orEmpty().map { it.entry() },
        paths = db.paths.map { SignatureEntries.PathEntry(it.id, it.path, it.framework, confidence(it.confidence), category(it.category)) },
        sockets = db.sockets.map { SignatureEntries.SocketEntry(it.id, it.name, it.framework, confidence(it.confidence), category(it.category)) },
        properties = db.properties.map { SignatureEntries.PropertyEntry(it.id, it.keyPrefix, it.framework, confidence(it.confidence), category(it.category), it.valueContains) },
        apps = db.apps.map {
            SignatureEntries.AppEntry(it.id, it.packageNames, it.certPins, it.dexStrings, it.framework, confidence(it.confidence), category(it.category))
        },
        filesystems = db.filesystems.map { SignatureEntries.FilesystemEntry(it.id, it.fsName, it.framework, confidence(it.confidence), category(it.category)) },
        deviceBaselines = db.deviceBaselines.map { SignatureEntries.DeviceBaselineEntry(it.model, it.mountCountMin ?: 0, it.stDev) },
    )

    private val positiveHex = Regex("[0-9a-fA-F]{1,16}")

    private fun parsePositive(value: String?): Long? =
        value?.takeIf(positiveHex::matches)?.toLongOrNull(16)?.takeIf { it > 0 }

    /**
     * APD-FR-001: Skip unsupported local entries and reject explicit configuration errors in strict
     * mode.
     */
    fun toSupercallSpecs(
        db: SignatureDb = this.db,
        strict: Boolean = false,
    ): List<com.detectany.core.model.SupercallSpec> {
        val apatchCount = db.supercalls.count { it.family == "apatch_supercall" }
        val prctlCount = db.supercalls.count { it.family == "ksu_prctl" }
        return db.supercalls.mapNotNull { e ->
            if (e.family == "ksu_prctl") {
                val option = parsePositive(e.magic1Hex)
                if (prctlCount != 1 || option == null || option !in SupercallSpec.LEGACY_OPTION_RANGE) {
                    require(!strict) { "Duplicate ksu_prctl configuration or invalid option" }
                    return@mapNotNull null
                }
                return@mapNotNull SupercallSpec(family = e.family, magic1 = option)
            }
            if (e.family == "apatch_supercall") {
                val cmd = parsePositive(e.helloCmdHex)
                val magic = parsePositive(e.helloMagicHex)
                if (apatchCount != 1 || e.superkey.isNullOrBlank() || cmd == null || magic == null) {
                    require(!strict) { "Duplicate APatch configuration or invalid field" }
                    return@mapNotNull null
                }
                return@mapNotNull com.detectany.core.model.SupercallSpec(
                    family = e.family, superkey = e.superkey, helloCmd = cmd, helloMagic = magic,
                )
            }
            com.detectany.core.model.SupercallSpec(
                family = e.family,
                magic1 = e.magic1Hex?.let { java.lang.Long.parseUnsignedLong(it, 16) },
                magic2 = e.magic2Hex?.let { java.lang.Long.parseUnsignedLong(it, 16) },
                superkey = e.superkey,
                helloCmd = e.helloCmdHex?.let { java.lang.Long.parseUnsignedLong(it, 16) },
            )
        }
    }

    internal fun confidence(tag: String): Confidence = when (tag.uppercase()) {
        "A" -> Confidence.A
        "B" -> Confidence.B
        "C" -> Confidence.C
        else -> throw IllegalArgumentException("unknown confidence tag: $tag")
    }

    internal fun category(tag: String): Finding.Category = Finding.Category.valueOf(tag)
}

// Build-time entry point. No signing key or update channel is required.
internal fun main() {
    BundledSignatureDb.toEntries()
    BundledSignatureDb.toSupercallSpecs(strict = true)
}
