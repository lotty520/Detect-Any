package com.detectany.collectors.virtualenv

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding

/**
 * Host-testable container ownership checks.
 */
object ContainerMatching {
    fun packageMissing(packages: Array<String>?, self: String): Boolean =
        !packages.isNullOrEmpty() && self !in packages

    // Preserve the legacy substring decision while comparing structured ownership in debug builds.
    fun pathMismatch(parent: String?, self: String): Boolean = parent != null && !parent.contains(self)

    internal fun pathFinding(parent: String?, self: String): Finding? {
        if (!pathMismatch(parent, self)) return null
        return Finding(
            "virtual.container.path", CollectorId.C10_VIRTUAL_ENV, Confidence.B,
            Finding.Category.VIRTUAL_ENV, null, "Private data directory does not contain the application package name.",
        )
    }

    /**
     * An absent cgroup UID provides no evidence.
     */
    fun cgroupUidMismatch(cgroupText: String, myUid: Int): Boolean {
        val m = Regex("uid_(\\d+)").find(cgroupText) ?: return false
        return m.groupValues[1].toIntOrNull()?.let { it != myUid } ?: false
    }
}
