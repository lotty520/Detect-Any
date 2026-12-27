package com.detectany.collectors.behaviorcheck

import com.detectany.core.nativeplatform.views.ServiceViews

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
    ): Boolean = ServiceViews.isKnownAutomation(svc, knownPackages, componentMarkers)

    /**
     * Account for thread name truncation and older instrumentation prefixes.
     */
    fun isInstrumentationThread(comm: String): Boolean =
        ServiceViews.isInstrumentationThread(comm)
}
