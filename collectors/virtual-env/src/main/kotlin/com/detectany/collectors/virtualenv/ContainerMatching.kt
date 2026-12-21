package com.detectany.collectors.virtualenv

/**
 * Host-testable container and user profile classification.
 */
object ContainerMatching {

    /** Known clone profile IDs. */
    const val CLONE_USER_ID = 999

    /** Use user type when available and numeric IDs as a fallback. */
    enum class UserContext { MAIN, CLONE, PROFILE_OR_SECONDARY }

    /**
     * Prefer profile information from API 30 onwards.
     */
    fun classifyProfile(isProfile: Boolean?, isManagedProfile: Boolean?): UserContext? = when {
        isProfile == null || isManagedProfile == null -> null // Let the numeric fallback handle unavailable queries.
        isProfile && !isManagedProfile -> UserContext.CLONE
        isProfile -> UserContext.PROFILE_OR_SECONDARY // Managed work profiles are legitimate.
        else -> null // Distinguish full users from profiles.
    }

    /** Allow secondary users and work profiles on older releases. */
    fun classifyUser(userId: Int): UserContext = when {
        userId == CLONE_USER_ID -> UserContext.CLONE
        userId >= 10 -> UserContext.PROFILE_OR_SECONDARY
        else -> UserContext.MAIN
    }

    /**
     * An absent cgroup UID provides no evidence.
     */
    fun cgroupUidMismatch(cgroupText: String, myUid: Int): Boolean {
        val m = Regex("uid_(\\d+)").find(cgroupText) ?: return false
        return m.groupValues[1].toIntOrNull()?.let { it != myUid } ?: false
    }
}
