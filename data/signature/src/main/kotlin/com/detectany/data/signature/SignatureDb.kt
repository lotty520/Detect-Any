package com.detectany.data.signature

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Versioned signature data allows updates independently of app releases.
 */
@Serializable
data class SignatureDb(
    val version: Long,
    val paths: List<PathEntry> = emptyList(),
    val apps: List<AppEntry> = emptyList(),
    val sockets: List<SocketEntry> = emptyList(),
    val properties: List<PropertyEntry> = emptyList(),
    val supercalls: List<SupercallEntry> = emptyList(),
    val filesystems: List<FilesystemEntry> = emptyList(),
    val keyboxBlacklist: List<KeyboxEntry> = emptyList(),
    val deviceBaselines: List<DeviceBaseline> = emptyList(),
    val systemCas: List<SystemCaEntry> = emptyList(),
    /** Exact overlay mount source labels mapped to framework keys. */
    val overlaySources: Map<String, String> = emptyMap(),
    val mountPair: MountPair? = null,
    val mountChecks: MountChecks? = null,
    val mountPairAlternates: AlternateLayouts = AlternateLayouts(),
) {
    // A missing field inherits on delta. [] must round-trip, and JSON null is invalid.
    @Serializable(with = LayoutCodec::class)
    data class AlternateLayouts(val items: List<MountPair>? = null)

    object LayoutCodec : KSerializer<AlternateLayouts> {
        private val list = ListSerializer(MountPair.serializer())
        override val descriptor = list.descriptor
        override fun deserialize(decoder: Decoder) = AlternateLayouts(list.deserialize(decoder))
        override fun serialize(encoder: Encoder, value: AlternateLayouts) =
            list.serialize(encoder, requireNotNull(value.items))
    }

    @Serializable
    data class MountChecks(val devpts: Boolean = false, val overlaySource: String? = null)

    @Serializable
    data class MountPair(
        val source: String,
        val framework: String,
        val parentPoint: String,
        val parentType: String,
        val childPoint: String,
        val childType: String,
    )

    @Serializable
    data class SystemCaEntry(
        val framework: String,
        val commonName: String,
        val organization: String,
        /** Empty matches an absent OU only. */
        val organizationalUnit: String,
        /** Existing profiles permit a parenthesized instance name. */
        val allowInstanceSuffix: Boolean = true,
    )

    @Serializable
    data class PathEntry(
        val id: String,
        val path: String,
        val framework: String? = null,
        /** Match the evidence grades in the core model. */
        val confidence: String,
        val category: String,
        val since: String? = null,
        val until: String? = null,
    )

    @Serializable
    data class AppEntry(
        val id: String,
        val packageNames: List<String>,
        val certPins: List<String> = emptyList(),
        val dexStrings: List<String> = emptyList(),
        val framework: String,
        val confidence: String,
        val category: String,
        val since: String? = null,
        val until: String? = null,
    )

    @Serializable
    data class SocketEntry(
        val id: String,
        val name: String,
        val framework: String? = null,
        val confidence: String,
        val category: String,
        val since: String? = null,
        val until: String? = null,
    )

    @Serializable
    data class PropertyEntry(
        val id: String,
        val keyPrefix: String,
        val framework: String? = null,
        val confidence: String,
        val category: String,
        val valueContains: String? = null,
        val since: String? = null,
        val until: String? = null,
    )

    /** Store runtime parameters in versioned data. */
    @Serializable
    data class SupercallEntry(
        val family: String,
        val magic1Hex: String? = null,
        val magic2Hex: String? = null,
        val superkey: String? = null,
        val helloCmdHex: String? = null,
        val helloMagicHex: String? = null,
        val framework: String,
        val since: String? = null,
        val until: String? = null,
    )

    /** Registered kernel filesystem types. */
    @Serializable
    data class FilesystemEntry(
        val id: String,
        /** Strip the optional nodev prefix before matching. */
        val fsName: String,
        val framework: String?,
        val confidence: String,
        val category: String,
        val since: String? = null,
        val until: String? = null,
    )

    /** Revoked certificate serial numbers. */
    @Serializable
    data class KeyboxEntry(
        val serialHex: String,
        val reason: String? = null,
        val since: String? = null,
    )

    /** Per-model mount and device number baselines. */
    @Serializable
    data class DeviceBaseline(
        val model: String,
        val mountCountMin: Int? = null,
        val stDev: Map<String, Long> = emptyMap(),
    )
}

/** Validate both the unmerged input (before duplicate IDs disappear) and the effective snapshot. */
internal fun SignatureDb.validationError(partial: Boolean = false): String? {
    val token = Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
    mountChecks?.overlaySource?.let { if (!token.matches(it)) return "invalid overlay check source" }
    val alternates = mountPairAlternates.items.orEmpty()
    if (alternates.size > 1) return "too many alternate layouts"
    for (pair in listOfNotNull(mountPair) + alternates) {
        if (!listOf(pair.source, pair.framework, pair.parentType, pair.childType).all(token::matches)) {
            return "invalid mount pair identifier"
        }
        if (!pair.parentPoint.startsWith('/') || pair.parentPoint.length > 256 ||
            !pair.parentPoint.drop(1).split('/').all(token::matches) ||
            pair.childPoint.substringBeforeLast('/', "") != pair.parentPoint ||
            !token.matches(pair.childPoint.substringAfterLast('/'))
        ) return "invalid mount pair path"
    }
    alternates.singleOrNull()?.let { alt ->
        val main = mountPair
        if (main == null) {
            if (!partial) return "missing primary mount pair"
        } else {
            if (alt.source != main.source || alt.framework != main.framework ||
                alt.parentType != main.parentType || alt.childType != main.childType
            ) return "incompatible alternate layout"
            if (alt.parentPoint == main.parentPoint || alt.parentPoint.startsWith(main.parentPoint + "/") ||
                main.parentPoint.startsWith(alt.parentPoint + "/")
            ) return "overlapping mount pairs"
        }
    }
    val ids = HashSet<String>()
    val targets = HashSet<String>()
    for (entry in paths) {
        val path = entry.path
        val reserved = entry.id.startsWith("path.su.")
        val target = path.trimEnd('/').substringAfterLast('/') == "su"
        if (!reserved && !target) continue
        if (!reserved || !target || entry.id.removePrefix("path.su.").isBlank()) return "invalid su path ID"
        if (!ids.add(entry.id) || !targets.add(path)) return "duplicate su ID or path"
        if (entry.framework != null || entry.confidence != "C" || entry.category != "ROOT_USERSPACE") {
            return "invalid su classification"
        }
        if (!path.startsWith('/') || path.drop(1).split('/').any { it.isEmpty() || it == "." || it == ".." } ||
            path.any { it.isISOControl() || it in "*?[]{}\\" } ||
            listOf("/data/data/", "/data/user/", "/data/user_de/").any(path::startsWith)
        ) return "invalid su target"
    }
    if (apps.any { it.id.startsWith("path.su.") } || sockets.any { it.id.startsWith("path.su.") } ||
        properties.any { it.id.startsWith("path.su.") } || filesystems.any { it.id.startsWith("path.su.") }
    ) return "reserved su path ID"
    return null
}
