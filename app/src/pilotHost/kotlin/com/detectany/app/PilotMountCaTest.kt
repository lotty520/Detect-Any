package com.detectany.app

import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.engine.MountFacts
import com.detectany.engine.MountRoundFacts
import java.security.KeyStore
import java.security.ProviderException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import org.junit.Assert.*
import org.junit.Test

/** Local JDK certificate with synthetic profile matching. Never modifies a system store. */
class PilotMountCaTest {
    @Test fun partialStoreWithoutViewRetainsDeduplicatedSlots() {
        val db = BundledSignatureDb.db
        val names = db.systemCas.map { it.framework }.sorted()
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        val ca = factory.trustManagers.filterIsInstance<X509TrustManager>().first().acceptedIssuers.first {
            it.basicConstraints >= 0 && it.subjectX500Principal == it.issuerX500Principal
        }
        val store = KeyStore.getInstance("JKS").apply {
            load(null)
            repeat(4) { setCertificateEntry("system:private$it", ca) }
            setCertificateEntry("user:excluded", ca)
        }
        var calls = 0
        val trial = MountTrial.Extended(db.deviceBaselines.first().model)
        val collector = MountCollector(mountInfoReader = { throw SecurityException() },
            fsEntries = BundledSignatureDb.toEntries(db).filesystems, caStore = { store },
            caMatcher = { when (++calls) {
                1 -> names.last()
                2 -> throw ProviderException()
                else -> names.first()
            } })
        val legacy = trial.observe(collector).collect(ScanInput(ScanTier.L2, 35, 35, null, null))
        val bytes = trial.encode(db)
        val facts = trial.compare(bytes, legacy)
        assertEquals(4, calls)
        assertEquals(MountFacts.View.UNAVAILABLE, facts.sample.view)
        assertTrue(facts.devices.isEmpty() && facts.partitions.isEmpty())
        assertEquals(MountRoundFacts.Certificates.CA_INCOMPLETE, facts.certificates)
        assertEquals(listOf(1, names.size), facts.caSlots)
        assertEquals(listOf(names.first(), names.last()), legacy.findings.map { it.framework })
        for (secret in names + listOf("private", ca.subjectX500Principal.name)) {
            assertFalse(bytes.decodeToString().contains(secret))
        }
    }
}
