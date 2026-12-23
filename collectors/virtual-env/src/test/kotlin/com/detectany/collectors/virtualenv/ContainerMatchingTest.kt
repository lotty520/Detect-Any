package com.detectany.collectors.virtualenv

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Test cgroup UID ownership independently of profile type. */
class ContainerMatchingTest {
    @Test fun failedReadsKeepIndependentEvidenceAndNeverEchoExceptions() {
        val marker = "UNIQUE_TEST_MARKER"
        val failed = Reading.read<String> { throw SecurityException(marker) }
        val samples = ContainerInputs("example.client", 7, Reading.read { arrayOf("example.other") },
            Reading.read { throw java.io.IOException(marker) }, failed)
        val hit = samples.baseline().single()
        assertTrue(failed.failure == "DENIED")
        assertTrue(hit.confidence == com.detectany.core.model.Confidence.C)
        assertTrue(hit.raw == mapOf("pkgMissing" to "true", "cgroupMismatch" to "false"))
        assertFalse(marker in hit.toString() + samples.cgroup.failure + failed.failure)
        assertTrue(ContainerInputs("example.client", 7, Reading.read { throw IllegalStateException(marker) },
            failed, Reading.read { "/data/user/0/example.other" }).baseline().single().ruleId == "virtual.container.path")
    }
    @Test fun noRawPathOrDigestAtCollectionBoundary() {
        val parent = "/data/user/0/example.secret/UNIQUE_TEST_MARKER"
        val finding = requireNotNull(ContainerMatching.pathFinding(parent, "example.client"))
        assertTrue(finding.confidence == com.detectany.core.model.Confidence.B)
        assertTrue(finding.raw.isEmpty())
        assertFalse(finding.toString().contains("UNIQUE_TEST_MARKER"))
        assertFalse(finding.toString().contains(parent.hashCode().toString()))
        assertTrue(ContainerMatching.pathFinding(null, "example.client") == null)
    }
    @Test fun preserveBaselineAndConfirmRejectedCandidateIsASubset() {
        val self = "example.client"
        val host = "example.host"
        assertFalse(ContainerMatching.pathMismatch(null, self))
        assertFalse(ContainerMatching.pathMismatch("/data/user/10/$host/$self", self))
        assertFalse(ContainerMatching.pathMismatch("/data/data/$self.extra", self))
        assertTrue(ContainerMatching.pathMismatch("/data/user/0/$host", self))
        assertFalse(ContainerMatching.cgroupUidMismatch("0::/uid_7\n1:cpu:/uid_8", 7))
        for (packages in listOf(null, emptyArray(), arrayOf(self), arrayOf(self, host), arrayOf(host))) {
            val old = ContainerMatching.packageMissing(packages, self)
            assertTrue(old == (packages?.toList() == listOf(host)))
            for (owner in listOf(null, self, host, "example.other")) {
                val linked = packages != null && self !in packages && owner != null && owner in packages
                assertFalse(linked && !old)
            }
        }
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
