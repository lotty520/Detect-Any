package com.detectany.collectors.behaviorcheck

/** One worker's relations. Local package suffixes are never serialized. */
class PostureObservation internal constructor() {
    var vpn: Boolean? = null
        internal set
    var alwaysOn: Boolean? = null
        internal set
    var sources: Set<String> = emptySet()
        internal set
    var incomplete = false
        internal set
    var settingsUnavailable = false
        internal set
    var instrumentationThread = false
        internal set
    var argv = false
        internal set
    var customClass = false
        internal set
    var telephony: Boolean? = null
        internal set
    var modems = 0
        internal set
    var loaded = 0
        internal set
    var absent = 0
        internal set
    var simBlank = false
        internal set
    var networkBlank = false
        internal set
    var operatorBlank = false
        internal set
    var countriesDiffer = false
        internal set
    var zoneDiffers: Boolean? = null
        internal set
    var localeDiffers: Boolean? = null
        internal set
    var present: Boolean? = null
        internal set
    var level: Int? = null
        internal set
    var zeroVoltage = false
        internal set
    var zeroTemperature = false
        internal set
    var emptySupply: Boolean? = null
        internal set

    private val names = mutableListOf<String>()
    private val profiles = mutableListOf<Int>()
    val services: List<Int> get() = profiles.toList()
    fun localPackage(slot: Int) = names[slot]

    internal fun service(pkg: String, known: Boolean, profile: AccessibilityEvidence.Profile?) {
        // Retain one overflow sentinel for rejection. Never truncate the production result.
        if (profiles.size > 64) return
        names.add(pkg)
        profiles.add(com.detectany.core.nativeplatform.views.ServiceViews.mask(
            known, profile?.capabilities, profile?.canTakeScreenshot))
    }
}
