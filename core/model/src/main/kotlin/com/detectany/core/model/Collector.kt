package com.detectany.core.model

/**
 * Common collector contract. Keep framework signatures in data and observations in collectors.
 */
interface Collector {
    val id: CollectorId

    /**
     * Never propagate collection failures. Report restrictions through status and metadata.
     */
    fun collect(input: ScanInput): CollectorResult
}

/** Stable identifiers used by scan plans and reports. */
enum class CollectorId {
    // Core integrity observations.
    C1_PATH,
    C2_MOUNT,
    C3_PROPERTY,
    C4_ENDPOINT,
    C5_APP_FINGERPRINT,
    C6_MEMORY_MAP,
    C7_CODE_INTEGRITY,
    C8_BEHAVIOR,

    // Additional environment domains.
    /** Process instrumentation. */
    C9_INSTRUMENTATION,
    /** Virtual hardware and emulators. */
    C10_VIRTUAL_ENV,
    /** Network, automation and behavioral checks. */
    C11_BEHAVIORAL,
    /** Screen sharing and remote control. */
    C12_SCREEN_SHARE,

    /** Hardware key attestation for the deep tier. */
    C13_ATTESTATION,
}

/** Environment snapshot and selected scan tier. */
data class ScanInput(
    val tier: ScanTier,
    val apiLevel: Int,
    val targetSdk: Int,
    val kernelRelease: String?,
    val abi: String?,
)

/** Collector status, findings and diagnostic metadata. */
data class CollectorResult(
    val collector: CollectorId,
    val status: Status,
    val findings: List<Finding> = emptyList(),
    val meta: Map<String, String> = emptyMap(),
) {
    enum class Status { OK, DEGRADED, BLOCKED }
}

/** One observation with attribution and supporting evidence. */
data class Finding(
    /** Stable rule identifier from bundled or updated signatures. */
    val ruleId: String,
    val collector: CollectorId,
    val confidence: Confidence,
    /** Evidence category. */
    val category: Category,
    /** Attributed framework, if known. */
    val framework: String?,
    /** Human-readable evidence shown in the report. */
    val detail: String,
    /** Structured observations require redaction before export. */
    val raw: Map<String, String> = emptyMap(),
) {
    enum class Category {
        // Core categories.
        ROOT_KERNEL,
        ROOT_USERSPACE,
        HOOK,
        ZYGISK,
        ATTESTATION_SPOOF,
        REPACKAGED,
        ANTI_DETECT_PRESENT,

        // Environment and device categories.
        /** Dynamic instrumentation. */
        INSTRUMENTATION,
        /** Virtual machines and containers. */
        VIRTUAL_ENV,
        /** Emulated hardware. */
        EMULATOR,
        /** VPN, proxy and interception indicators. */
        NETWORK_MITM,
        /** Automation and input injection. */
        AUTOMATION,
        /** Clock manipulation. */
        SPEED_HACK,
        /** Mock location. */
        GPS_SPOOF,
        /** Virtual camera or altered video. */
        CAMERA_SPOOF,
        /** Device identity changes. */
        DEVICE_SPOOF,
        /** Missing or inconsistent SIM state. */
        SIM_ANOMALY,
        /** Screen sharing or casting. */
        SCREEN_SHARE,
        /** Remote desktop control. */
        REMOTE_CONTROL,
        /** Overlays and obscured input. */
        OVERLAY_INJECTION,
    }
}
