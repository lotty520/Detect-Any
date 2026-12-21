package com.detectany.collectors.behaviorcheck

/**
 * Match automation components and instrumentation thread names without Android dependencies.
 */
object AutomationMatching {

    /**
     * Match full component names as well as known packages to cover embedded services.
     */
    fun isKnownAutomation(
        svc: String,
        knownPackages: Set<String>,
        componentMarkers: Set<String>,
    ): Boolean {
        val svcLower = svc.lowercase()
        val pkg = svc.substringBefore("/").lowercase()
        return knownPackages.any { pkg.contains(it.lowercase()) } ||
            componentMarkers.any { svcLower.contains(it) }
    }

    /**
     * Account for thread name truncation and older instrumentation prefixes.
     */
    fun isInstrumentationThread(comm: String): Boolean =
        comm.startsWith("instr:", ignoreCase = true) || comm.equals("instrumentation", ignoreCase = true)
}
