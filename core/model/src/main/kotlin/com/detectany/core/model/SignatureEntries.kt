package com.detectany.core.model

/**
 * Entries supplied by the bundled database or signed updates.
 */
data class SignatureEntries(
    val paths: List<PathEntry> = emptyList(),
    val sockets: List<SocketEntry> = emptyList(),
    val properties: List<PropertyEntry> = emptyList(),
    val apps: List<AppEntry> = emptyList(),
    val filesystems: List<FilesystemEntry> = emptyList(),
    val deviceBaselines: List<DeviceBaselineEntry> = emptyList(),
    val mountPair: MountPair? = null,
    val mountChecks: MountChecks? = null,
    val mountPairAlternates: List<MountPair> = emptyList(),
) {
    data class MountChecks(val devpts: Boolean = false, val overlaySource: String? = null)

    data class MountPair(
        val source: String,
        val framework: String,
        val parentPoint: String,
        val parentType: String,
        val childPoint: String,
        val childType: String,
    )

    data class PathEntry(
        val id: String,
        val path: String,
        val framework: String?,
        val confidence: Confidence,
        val category: Finding.Category,
    )

    data class SocketEntry(
        val id: String,
        /** Unix socket table pattern. */
        val name: String,
        val framework: String?,
        val confidence: Confidence,
        val category: Finding.Category,
    )

    data class PropertyEntry(
        val id: String,
        /** Property name or prefix. */
        val keyPrefix: String,
        val framework: String?,
        val confidence: Confidence,
        val category: Finding.Category,
        /** When present, require this substring to avoid matching benign default values. */
        val valueContains: String? = null,
    )

    /** Per-model mount expectations. */
    data class DeviceBaselineEntry(
        val model: String,
        /** Conservative lower bound on the observed mount count. */
        val mountCountMin: Int,
        /** Expected device numbers. Temporary mounts can change between boots. */
        val stDev: Map<String, Long> = emptyMap(),
    )

    data class FilesystemEntry(
        val id: String,
        /** Registered filesystem name without the optional nodev prefix. */
        val fsName: String,
        val framework: String?,
        val confidence: Confidence,
        val category: Finding.Category,
    )

    data class AppEntry(
        val id: String,
        /** Candidate package identifiers, including known variants. */
        val packageNames: List<String>,
        /** Certificate pins required after a package match. */
        val certPins: List<String> = emptyList(),
        /** DEX content markers for package identification. */
        val dexStrings: List<String> = emptyList(),
        val framework: String,
        val confidence: Confidence,
        val category: Finding.Category,
    )
}
