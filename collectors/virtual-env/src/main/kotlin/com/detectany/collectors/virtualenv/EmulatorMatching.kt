package com.detectany.collectors.virtualenv

/**
 * Match emulator builds while allowing stock vendor templates.
 */
object EmulatorMatching {

    val BUILD_PATTERNS = listOf(
        "generic", "google_sdk", "sdk_gphone", "vbox86", "nox", "ttVM", "ldplayer", "goldfish", "ranchu",
    )

    /**
     * Require exact device names for short Cuttlefish identifiers.
     */
    val CUTTLEFISH_CONTAINS = listOf("cutf")
    val CUTTLEFISH_EXACT = listOf("cvd")

    /** Keep all matching build patterns to preserve grading semantics. */
    fun buildPatternHits(
        fingerprint: String,
        model: String,
        product: String,
        hardware: String,
        patterns: List<String> = BUILD_PATTERNS,
    ): List<String> = patterns.filter { p ->
        fingerprint.contains(p, true) || model.contains(p, true) ||
            product.contains(p, true) || hardware.contains(p, true)
    }

    /** Distinguish substring patterns from exact device names. */
    fun cuttlefishHit(product: String, device: String): Boolean =
        CUTTLEFISH_CONTAINS.any { product.contains(it, true) || device.contains(it, true) } ||
            product.equals("cvd", true) || device.equals("cvd", true)
}
