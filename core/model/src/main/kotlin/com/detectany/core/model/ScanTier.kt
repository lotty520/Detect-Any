package com.detectany.core.model

/**
 * Select the scope of a scan.
 */
enum class ScanTier {
    /** Quick path and property checks. */
    L1,

    /** Full collection with scoring and evidence. */
    L2,

    /** Full scan plus hardware attestation. */
    L3,
}
