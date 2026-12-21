package com.detectany.compat.platform

/**
 * Apply OS, kernel and target SDK gates before entering native code.
 */
object ProbeCap {

    private val KERNEL_MEMFD = KernelVersion(3, 17, 0)
    private val KERNEL_GETRANDOM = KernelVersion(3, 17, 0)

    fun status(probe: Probe, env: PlatformEnv): ProbeStatus = when (probe) {
        Probe.PROC_NET_UNIX -> procNetUnix(env)

        // Block statx unconditionally, even when the kernel supports it.
        Probe.STATX -> ProbeStatus(probe, ProbeCapability.BLOCKED, "statx disabled by policy: kernel<4.11 on API24/25 and SIGSYS on 9-11")

        Probe.MEMFD_CREATE -> gateKernel(probe, env, KERNEL_MEMFD, "memfd_create requires kernel>=3.17 (3.10 may crash, never probe-fallback)")

        Probe.GETRANDOM -> when {
            env.apiLevel >= 28 && (env.kernel == null || env.kernel >= KERNEL_GETRANDOM) ->
                ProbeStatus(probe, ProbeCapability.ALLOWED, "bionic getrandom wrapper available")

            else -> ProbeStatus(probe, ProbeCapability.DEGRADED, "fallback to arc4random_buf (full-version available)")
        }

        Probe.EXEC_FROM_HOME -> if (env.targetSdk >= 29) {
            ProbeStatus(probe, ProbeCapability.BLOCKED, "W^X: execve from app home dir blocked for targetSdk>=29")
        } else {
            ProbeStatus(probe, ProbeCapability.ALLOWED, "allowed for legacy targetSdk (not relied upon)")
        }

        Probe.WX_MAPPING -> if (env.targetSdk >= 29) {
            ProbeStatus(probe, ProbeCapability.BLOCKED, "W^X: PROT_EXEC on writable fd blocked for targetSdk>=29")
        } else {
            ProbeStatus(probe, ProbeCapability.ALLOWED, "allowed for legacy targetSdk (not relied upon)")
        }

        Probe.KEY_ATTESTATION -> if (env.apiLevel >= 24) {
            ProbeStatus(probe, ProbeCapability.ALLOWED, "setAttestationChallenge since API 24; trust grading handled downstream")
        } else {
            ProbeStatus(probe, ProbeCapability.BLOCKED, "attestation API requires API 24")
        }
    }

    private fun procNetUnix(env: PlatformEnv): ProbeStatus = when {
        env.apiLevel <= 28 -> ProbeStatus(
            Probe.PROC_NET_UNIX,
            ProbeCapability.ALLOWED,
            "readable on API<=28 (Android 7 dividend)",
        )

        env.apiLevel == 29 && env.targetSdk <= 25 -> ProbeStatus(
            Probe.PROC_NET_UNIX,
            ProbeCapability.ALLOWED,
            "untrusted_app_25 domain exempted on API 29",
        )

        else -> ProbeStatus(
            Probe.PROC_NET_UNIX,
            ProbeCapability.BLOCKED,
            "EACCES on API>=29 for targetSdk>=26 / API>=10; use connect() probing fallback",
        )
    }

    private fun gateKernel(
        probe: Probe,
        env: PlatformEnv,
        min: KernelVersion,
        blockedReason: String,
    ): ProbeStatus {
        val kernel = env.kernel
            ?: return ProbeStatus(probe, ProbeCapability.BLOCKED, "unknown kernel version: conservative block")
        return if (kernel >= min) {
            ProbeStatus(probe, ProbeCapability.ALLOWED, "kernel ${kernel} >= $min")
        } else {
            ProbeStatus(probe, ProbeCapability.BLOCKED, blockedReason)
        }
    }
}
