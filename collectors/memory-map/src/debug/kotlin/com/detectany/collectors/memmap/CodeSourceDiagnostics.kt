package com.detectany.collectors.memmap

import com.detectany.core.model.ScanTier
import com.detectany.identity.SourceReview
import com.detectany.identity.project

/** Owned by RuntimeIdentityMonitor. No path, module name or snapshot survives this call. */
object CodeSourceSession {
    private class Registration
    @Volatile private var active: Registration? = null

    @JvmSynthetic
    fun attach(): AutoCloseable {
        val registration = Registration()
        active = registration
        return AutoCloseable { if (active === registration) active = null }
    }

    internal fun token(tier: ScanTier): Any? = if (tier == ScanTier.L1) null else active

    internal fun inspect(token: Any?, review: SourceReview?): Map<String, String> {
        if (token !is Registration || active !== token || review == null) return emptyMap()
        val summary = review.project()
        return if (active === token) summary else emptyMap()
    }
}
