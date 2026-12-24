package com.detectany.data.signature

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Private build input. This is independent of the signed, public database format. */
@Serializable
data class LocalAppLists(
    val schemaVersion: Int,
    val apps: List<SignatureDb.AppEntry> = emptyList(),
    val appPaths: List<SignatureDb.PathEntry> = emptyList(),
    val remoteDesktop: Map<String, String> = emptyMap(),
    val automationPackages: Set<String> = emptySet(),
    val componentMarkers: Set<String> = emptySet(),
    val accessibilityAllowlist: Set<String> = emptySet(),
) {
    /** Keep C12 limited to packages already visible to the app. */
    val queries: Set<String>
        get() = apps.flatMapTo(sortedSetOf()) { it.packageNames }

    /** Reapply after every snapshot change. Public updates cannot supply installed-app probes. */
    fun collectorEntries(db: SignatureDb) = BundledSignatureDb.toEntries(
        db.copy(
            apps = apps,
            paths = db.paths.filterNot { it.path.startsWith("/data/data/") || it.path.startsWith("/data/user/") } +
                appPaths,
        ),
    )

    companion object {
        val EMPTY = LocalAppLists(1)
        private val packagePattern = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")

        fun parse(text: String): LocalAppLists {
            val lists = Json.decodeFromString(serializer(), text)
            require(lists.schemaVersion == 1)
            require(lists.apps.map { it.id }.distinct().size == lists.apps.size)
            require(lists.appPaths.map { it.id }.distinct().size == lists.appPaths.size)
            require(lists.apps.all { entry ->
                entry.id.startsWith("app.") && entry.framework.isNotBlank() &&
                    entry.packageNames.isNotEmpty() && entry.dexStrings.none { it.isBlank() } &&
                    entry.certPins.all { it.matches(Regex("[a-fA-F0-9]{64}")) }
            })
            require(lists.appPaths.all { entry ->
                entry.id.startsWith("path.") && !entry.id.startsWith("path.su.") && entry.path.startsWith("/data/data/") &&
                    packagePattern.matches(entry.path.removePrefix("/data/data/"))
            })
            require((lists.queries + lists.remoteDesktop.keys + lists.automationPackages +
                lists.accessibilityAllowlist).all(packagePattern::matches))
            require(lists.remoteDesktop.values.none(String::isBlank))
            require(lists.componentMarkers.none(String::isBlank))
            // Also check the model enums at build time.
            lists.collectorEntries(SignatureDb(0))
            return lists
        }
    }
}
