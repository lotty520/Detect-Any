package com.detectany.collectors.screenshare

/**
 * Classify virtual displays separately from scoring. ADB evidence cannot supply a second behavioral
 * finding.
 */
object VirtualDisplayClassifier {

    /** Increment when the classification table changes. */
    const val CALIBRATION_VERSION = 1

    /** Shell-owned displays. */
    private val SHELL_DISPLAY_NAMES = listOf("scrcpy")

    /** Reserve container classifications for verified observations. */
    private val CONTAINER_DISPLAY_PATTERNS: List<Regex> = emptyList()

    /** Keep the vendor allowlist empty until legitimate display patterns have been validated. */
    private val LEGIT_CAST_PATTERNS: List<Regex> = emptyList()

    /** Developer simulated displays. */
    private val DEV_SIMULATE_NAME = Regex("^Overlay #\\d+$")

    enum class DisplayClass { SHELL_OWNED, CONTAINER_APP, LEGIT_CAST_OEM, DEV_SIMULATE, UNKNOWN }

    /** Capture raw platform values for one display. */
    data class DisplaySnapshot(
        val displayId: Int,
        val name: String?,
        val flags: Int,
        val isSelf: Boolean,
    )

    /** Observations shared by all displays in the scan. */
    data class ClassifyContext(
        val overlaySimulateSetting: String?,       // Read the global simulation setting by key.
        val adbPresent: Boolean,                   // ADB observation from this scan.
        val castRouteNames: Set<String> = emptySet(), // Active media routes.
    )

    data class Classification(
        val cls: DisplayClass,
        val chain: List<String>,
    )

    /**
     * Classify each display independently. Synthetic fixtures do not establish production patterns.
     */
    fun classify(
        snapshot: DisplaySnapshot,
        ctx: ClassifyContext,
        shellNames: List<String> = SHELL_DISPLAY_NAMES,
        containerPatterns: List<Regex> = CONTAINER_DISPLAY_PATTERNS,
        legitPatterns: List<Regex> = LEGIT_CAST_PATTERNS,
    ): Classification {
        val chain = mutableListOf<String>()
        val n = snapshot.name.orEmpty()

        // Shell-owned display pattern.
        if (shellNames.any { n.equals(it, ignoreCase = true) }) {
            chain += "name='$n' ∈ SHELL_DISPLAY_NAMES"
            return Classification(DisplayClass.SHELL_OWNED, chain)
        }
        // Container display pattern.
        containerPatterns.firstOrNull { it.containsMatchIn(n) }?.let {
            chain += "name='$n' ~ CONTAINER_DISPLAY_PATTERNS"
            return Classification(DisplayClass.CONTAINER_APP, chain)
        }
        // Corroborate a cast display with the matching active route.
        if (legitPatterns.any { it.containsMatchIn(n) } || ctx.castRouteNames.any { it.equals(n, ignoreCase = true) }) {
            chain += "name='$n' ∈ LEGIT_CAST_PATTERNS/routes(${ctx.castRouteNames.joinToString("|")})"
            return Classification(DisplayClass.LEGIT_CAST_OEM, chain)
        }
        // Record whether settings corroborate the simulation name.
        if (DEV_SIMULATE_NAME.matches(n)) {
            val corrob = !ctx.overlaySimulateSetting.isNullOrBlank()
            chain += "name='$n' ~ Overlay#N" +
                (if (corrob) " + overlay_display_devices='${ctx.overlaySimulateSetting}' (corroborated by settings)" else " (name only, setting disabled)")
            return Classification(DisplayClass.DEV_SIMULATE, chain)
        }
        // For an unknown display, retain context without inferring ownership.
        chain += "name='$n' flags=0x${snapshot.flags.toString(16)} displayId=${snapshot.displayId} matches no known pattern"
        if (ctx.adbPresent) chain += "ADB signal present (supports shell creation but does not identify the creator)"
        return Classification(DisplayClass.UNKNOWN, chain)
    }

    /** Require a shell-owned display and corroborating ADB state for composite B. */
    fun compositeShellControl(selfClass: DisplayClass?, adbPresent: Boolean): Boolean =
        selfClass == DisplayClass.SHELL_OWNED && adbPresent
}
