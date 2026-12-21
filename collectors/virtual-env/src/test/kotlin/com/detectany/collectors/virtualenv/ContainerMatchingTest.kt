package com.detectany.collectors.virtualenv

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Test profile and container classification. */
class ContainerMatchingTest {

    @Test
    fun userContextClassification() {
        // Primary and common user IDs.
        assertEquals(ContainerMatching.UserContext.MAIN, ContainerMatching.classifyUser(0))
        // Known numeric clone fallback.
        assertEquals(ContainerMatching.UserContext.CLONE, ContainerMatching.classifyUser(999))
        // Work profile and secondary user controls.
        assertEquals(ContainerMatching.UserContext.PROFILE_OR_SECONDARY, ContainerMatching.classifyUser(10))
        assertEquals(ContainerMatching.UserContext.PROFILE_OR_SECONDARY, ContainerMatching.classifyUser(11))
        assertEquals(ContainerMatching.UserContext.PROFILE_OR_SECONDARY, ContainerMatching.classifyUser(150))
    }

    @Test
    fun profileTypeClassification() {
        // Clone type takes precedence over numeric classification.
        assertEquals(ContainerMatching.UserContext.CLONE, ContainerMatching.classifyProfile(isProfile = true, isManagedProfile = false))
        // Managed work profile.
        assertEquals(ContainerMatching.UserContext.PROFILE_OR_SECONDARY, ContainerMatching.classifyProfile(isProfile = true, isManagedProfile = true))
        // Full user.
        assertEquals(null, ContainerMatching.classifyProfile(isProfile = false, isManagedProfile = false))
        // Defer to numeric classification when unavailable.
        assertEquals(null, ContainerMatching.classifyProfile(isProfile = null, isManagedProfile = false))
        assertEquals(null, ContainerMatching.classifyProfile(isProfile = true, isManagedProfile = null))
    }

    @Test
    fun cgroupUidMismatchDetectsContainer() {
        // Cgroup UID differs from the current process.
        val cgroupInContainer = "10:cpu:/uid_10261/pid_12345\n0::/\n"
        assertTrue(ContainerMatching.cgroupUidMismatch(cgroupInContainer, myUid = 10295))
        // Matching UID.
        val cgroupNormal = "10:cpu:/uid_10295/pid_1\n"
        assertFalse(ContainerMatching.cgroupUidMismatch(cgroupNormal, myUid = 10295))
        // A unified cgroup hierarchy may omit UID components.
        assertFalse(ContainerMatching.cgroupUidMismatch("0::/\n", myUid = 10295))
        // Empty input.
        assertFalse(ContainerMatching.cgroupUidMismatch("", myUid = 10295))
        // Use the first UID segment.
        assertTrue(ContainerMatching.cgroupUidMismatch("2:memory:/uid_10261\n0::/uid_99999\n", myUid = 10295))
    }
}
