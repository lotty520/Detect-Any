package com.detectany.compat.platform

/**
 * Gate platform operations by OS, kernel and target SDK before executing them.
 */
enum class Probe {
    /** Android may deny access to Unix socket tables. */
    PROC_NET_UNIX,

    /** Never call statx. A seccomp violation can terminate the process with SIGSYS. */
    STATX,

    /** Check kernel support and wrapper availability independently. */
    MEMFD_CREATE,

    /** Use the supported randomness API for the current platform. */
    GETRANDOM,

    /** Executable files in writable app directories are restricted on newer targets. */
    EXEC_FROM_HOME,

    /** Respect platform restrictions on writable executable mappings. */
    WX_MAPPING,

    /** Attestation verification handles device-specific constraints. */
    KEY_ATTESTATION,
}

/** Capability decision. */
enum class ProbeCapability {
    /** Run normally. */
    ALLOWED,

    /** Use restricted observations or an alternative interface. */
    DEGRADED,

    /** Do not execute. Report the coverage gap. */
    BLOCKED,
}

/** Include a machine-readable reason with the decision. */
data class ProbeStatus(val probe: Probe, val capability: ProbeCapability, val reason: String)
