package com.detectany.collectors.fsprobe

import com.detectany.core.model.CollectorResult.Status
import com.detectany.core.model.Confidence
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import java.security.KeyStore
import java.security.ProviderException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SystemCaProbeTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)
    private val mount = "3 1 0:39 / $CONSCRYPT_CA rw - tmpfs tmpfs rw"
    // Use a self-issued test CA from the host JDK, without touching the Android provider.
    private val ca by lazy {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        factory.trustManagers.filterIsInstance<X509TrustManager>().first().acceptedIssuers.first {
            it.basicConstraints >= 0 && it.subjectX500Principal == it.issuerX500Principal
        }
    }
    private fun store(count: Int) = KeyStore.getInstance("JKS").apply {
        load(null)
        setCertificateEntry("user:local", ca)
        repeat(count) { setCertificateEntry("system:alias$it", ca) }
    }

    private fun scan(
        // Readable mount table without a CA overlay. An empty table is a coverage failure.
        mounts: () -> List<String> = { listOf("2 1 8:1 / / ro - ext4 fixture ro") },
        store: () -> KeyStore = { store(1) },
        match: ((X500Principal) -> String?)? = { "example" },
    ) = MountCollector(
        mountInfoReader = mounts, deviceModel = { "" }, statSampler = { null }, fsEntries = emptyList(),
        caMatcher = match, caStore = store,
    ).collect(input)

    @Test fun noMountRequiredAndMatchesPastSixteenAreDeduplicated() {
        var calls = 0
        val result = scan(store = { store(20) }) {
            if (++calls > 16) "example" else null
        }
        assertEquals(20, calls) // The additional user alias must never reach the matcher.
        assertEquals(Status.OK, result.status)
        val ca = result.findings.single()
        assertEquals("system_ca.example", ca.ruleId)
        assertEquals(Confidence.C, ca.confidence)
        assertEquals("example", ca.framework)
        assertEquals(mapOf("evidence" to "system_ca_profile"), ca.raw)
        assertEquals("complete", result.meta["systemCa"])
    }

    @Test fun genericMountAndProfileAreIndependent() {
        val rows = listOf(mount, mount.replace(CONSCRYPT_CA, PARTITION_CA), mount)
        val both = scan({ rows })
        assertEquals(listOf("mount.system_ca_tmpfs", "system_ca.example"), both.findings.map { it.ruleId })
        assertNull(both.findings.first().framework)
        assertEquals(setOf("mountPoint", "fstype"), both.findings.first().raw.keys)
        assertEquals("mount.system_ca_tmpfs", scan({ rows }) { null }.findings.single().ruleId)
        assertTrue(scan { null }.findings.isEmpty())
        val legacy = scan({ rows }, { error("no configured profiles") }, null)
        assertEquals(Status.OK, legacy.status)
        assertNull(legacy.findings.single().framework)
    }

    @Test fun restrictedSourcesRetainIndependentEvidence() {
        for (rows in listOf(emptyList(), listOf("unparseable"))) {
            val caOnly = scan({ rows })
            assertEquals(Status.DEGRADED, caOnly.status)
            assertEquals("complete", caOnly.meta["systemCa"])
            assertEquals("system_ca.example", caOnly.findings.single().ruleId)
            assertEquals(Status.BLOCKED, scan({ rows }, { store(0) }).status)
        }
        val denied = scan({ throw SecurityException() })
        assertEquals(Status.DEGRADED, denied.status)
        assertEquals("system_ca.example", denied.findings.single().ruleId)
        val restricted = scan({ listOf(mount) }, { throw SecurityException("sensitive") })
        assertEquals(Status.DEGRADED, restricted.status)
        assertEquals("incomplete", restricted.meta["systemCa"])
        assertEquals("mount.system_ca_tmpfs", restricted.findings.single().ruleId)
        assertTrue("sensitive" !in restricted.toString())
        val unavailable = scan({ throw SecurityException() }, { throw SecurityException() })
        assertEquals(Status.BLOCKED, unavailable.status)
        val userOnly = scan(store = { store(0) }) { error("user certificate") }
        assertTrue(userOnly.findings.isEmpty())
        assertEquals(Status.DEGRADED, userOnly.status)
    }

    @Test fun malformedEntryDoesNotHideRemainingProducts() {
        var calls = 0
        val result = scan(store = { store(4) }) {
            when (++calls) {
                1 -> "first"
                2 -> throw ProviderException()
                else -> "second"
            }
        }
        assertEquals(Status.DEGRADED, result.status)
        assertEquals(listOf("first", "second"), result.findings.map { it.framework })
    }

    @Test fun caSlotsSurviveMissingViewAndPartialStoreWithoutReopening() {
        var opens = 0
        var reads = 0
        val target = defaultFsEntries().single()
        val source = MountCollector(mountInfoReader = { throw SecurityException() },
            caStore = { opens++; store(4) },
            caMatcher = { when (++reads) {
                1 -> "second"
                2 -> throw ProviderException()
                else -> "first"
            } })
        val observed = source.observeRelations(target, null, listOf("first", "second"))
        val result = observed.collect(input)
        assertEquals(1, opens)
        assertEquals(4, reads)
        assertEquals(listOf("first", "second"), result.findings.map { it.framework })
        assertEquals(MountRelations.CaState.INCOMPLETE, observed.relations?.caState)
        assertEquals(listOf(1, 2), observed.relations?.caSlots)
        val wrong = source.observeRelations(target, null, listOf("other"))
        wrong.collect(input)
        assertNull(wrong.relations)
    }
}
