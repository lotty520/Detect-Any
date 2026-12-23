package com.detectany.core.model

/** Local observations for the calling user. No user handles or identifiers leave the probe. */
data class UserEnvironment(
    val type: Type,
    val basis: Basis,
    val system: Boolean?,
    val profile: Boolean?,
    val managed: Boolean?,
    val visibleUsers: Int?,
    val otherInstalls: Int?,
    val legacyHint: Boolean,
    val workInstalls: Int? = null,
    val otherTypes: Map<Type, Int>? = null,
) {
    enum class Type { SYSTEM, SECONDARY, GUEST, FULL_USER, WORK, CLONE, PRIVATE, OTHER_PROFILE, UNKNOWN }
    enum class Basis { USER_TYPE, USER_FLAGS, CONFLICT, UNKNOWN }

    val visibleInstalls: Int? get() = otherInstalls?.takeIf { it in 0 until Int.MAX_VALUE }?.plus(1)

    /** Add the calling instance once, only when the per-target breakdown is complete. */
    val installsByType: Map<Type, Int>? get() {
        val total = visibleInstalls ?: return null
        if (total == 1) return mapOf(type to 1)
        val counts = otherTypes ?: return null
        if (counts.values.any { it <= 0 } || counts.values.sumOf { it.toLong() } != total - 1L) return null
        if (workInstalls != null && (counts[Type.WORK] ?: 0) != workInstalls) return null
        return counts + (type to (counts[type] ?: 0) + 1)
    }

    fun toMeta(): Map<String, String> = mapOf(
        "user.type" to type.name,
        "user.basis" to basis.name,
        "user.system" to (system?.toString() ?: "unknown"),
        "user.profile" to (profile?.toString() ?: "unknown"),
        "user.managed" to (managed?.toString() ?: "unknown"),
        "user.visible" to (visibleUsers?.toString() ?: "unknown"),
        "user.otherInstalls" to (otherInstalls?.toString() ?: "unknown"),
        "user.workInstalls" to (workInstalls?.toString() ?: "unknown"),
        "user.legacyHint" to legacyHint.toString(),
    ) + otherTypes.orEmpty().entries.associate { (type, count) -> "user.installs.${type.name}" to count.toString() }

    companion object {
        fun from(result: CollectorResult): UserEnvironment? {
            if (result.collector != CollectorId.C10_VIRTUAL_ENV || result.status == CollectorResult.Status.BLOCKED) return null
            val meta = result.meta
            val others = meta["user.otherInstalls"]?.toIntOrNull()?.takeIf { it in 0 until Int.MAX_VALUE }
            val counts = Type.entries.mapNotNull { type ->
                meta["user.installs.${type.name}"]?.let { type to (it.toIntOrNull() ?: -1) }
            }.toMap()
            return UserEnvironment(
                Type.entries.find { it.name == meta["user.type"] } ?: return null,
                Basis.entries.find { it.name == meta["user.basis"] } ?: return null,
                meta["user.system"]?.toBooleanStrictOrNull(),
                meta["user.profile"]?.toBooleanStrictOrNull(),
                meta["user.managed"]?.toBooleanStrictOrNull(),
                meta["user.visible"]?.toIntOrNull()?.takeIf { it > 0 },
                others,
                meta["user.legacyHint"] == "true",
                meta["user.workInstalls"]?.toIntOrNull()?.takeIf { others != null && it in 0..others },
                counts.takeIf { others != null && (others == 0 || it.isNotEmpty()) },
            )
        }
    }
}
