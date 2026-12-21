package com.detectany.compat.platform

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Test platform capability boundaries and supported fallbacks.
 */
class ProbeCapTest {

    private fun env(api: Int, target: Int = 35, kernel: String? = "4.14.186") =
        PlatformEnv(api, target, kernel?.let(KernelVersion::parse))

    // Block statx regardless of kernel or API version.

    @Test
    fun statxBlockedOnAndroid9To11() {
        for (api in 28..30) {
            assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.STATX, env(api)).capability, "api=$api")
        }
    }

    @Test
    fun statxBlockedEverywhereIncludingNewKernels() {
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.STATX, env(24, kernel = "3.10.101")).capability)
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.STATX, env(35, kernel = "6.1.75")).capability)
    }

    // Unix socket access depends on platform and target SDK.

    @Test
    fun procNetUnixReadableOnAndroid7And8() {
        for (api in 24..28) {
            assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.PROC_NET_UNIX, env(api)).capability, "api=$api")
        }
    }

    @Test
    fun procNetUnixBlockedOnAndroid10Plus() {
        for (api in 30..35) {
            assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.PROC_NET_UNIX, env(api)).capability, "api=$api")
        }
    }

    @Test
    fun procNetUnixOnApi29DependsOnTargetSdk() {
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.PROC_NET_UNIX, env(29, target = 25)).capability)
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.PROC_NET_UNIX, env(29, target = 26)).capability)
    }

    // Check memfd support before attempting the call.

    @Test
    fun memfdGatedByKernelVersion() {
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.MEMFD_CREATE, env(24, kernel = "3.10.101")).capability)
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.MEMFD_CREATE, env(25, kernel = "3.10.84")).capability)
    }

    @Test
    fun memfdAllowedOnModernKernels() {
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.MEMFD_CREATE, env(24, kernel = "3.18.120")).capability)
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.MEMFD_CREATE, env(24, kernel = "4.4.302")).capability)
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.MEMFD_CREATE, env(35, kernel = "6.1.75")).capability)
    }

    @Test
    fun memfdBlockedWhenKernelUnknown() {
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.MEMFD_CREATE, env(35, kernel = null)).capability)
    }

    // Use the compatible random source before API 28.

    @Test
    fun getrandomFallsBackToArc4randomOnApi24Kernel310() {
        val s = ProbeCap.status(Probe.GETRANDOM, env(24, kernel = "3.10.101"))
        assertEquals(ProbeCapability.DEGRADED, s.capability)
    }

    @Test
    fun getrandomDegradedOnApi24EvenWithNewKernelBecauseBionicWrapperMissing() {
        // An available wrapper does not guarantee a permitted syscall.
        assertEquals(ProbeCapability.DEGRADED, ProbeCap.status(Probe.GETRANDOM, env(25, kernel = "3.18.120")).capability)
    }

    @Test
    fun getrandomAllowedOnApi28PlusWithModernKernel() {
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.GETRANDOM, env(28, kernel = "4.4.302")).capability)
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.GETRANDOM, env(35, kernel = "6.1.75")).capability)
    }

    // Test execution and writable mapping restrictions.

    @Test
    fun execFromHomeBlockedForModernTargetSdk() {
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.EXEC_FROM_HOME, env(30, target = 29)).capability)
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.EXEC_FROM_HOME, env(28, target = 28)).capability)
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.WX_MAPPING, env(35, target = 35)).capability)
    }

    // Attestation availability.

    @Test
    fun keyAttestationAvailableSinceApi24() {
        assertEquals(ProbeCapability.ALLOWED, ProbeCap.status(Probe.KEY_ATTESTATION, env(24)).capability)
        assertEquals(ProbeCapability.BLOCKED, ProbeCap.status(Probe.KEY_ATTESTATION, env(23)).capability)
    }
}
