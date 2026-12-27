package com.detectany.app

import com.detectany.app.ui.CollectionReceipt
import com.detectany.app.ui.LocalScanner
import com.detectany.app.ui.ScanController
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.fixtures.publicInstrumentTable
import com.detectany.fixtures.publicScreenSession
import com.detectany.fixtures.publicVirtualTable
import com.detectany.sdk.AndroidFullReaders
import com.detectany.sdk.LocalAppTargets
import com.detectany.sdk.LocalCollection
import com.detectany.sdk.LocalServiceTargets
import com.detectany.sdk.QuickCollectorSdk
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.MountMemoryTargets
import com.detectany.data.signature.SystemCaProfiles
import com.detectany.core.nativeplatform.views.readSystemCertificates
import java.security.KeyStore

// Public v26 tables with system CA and foreground input enabled. No private app targets.
internal const val OFFLINE_PROFILE = 2601
internal val screenSession by lazy { publicScreenSession(OFFLINE_PROFILE) }

internal fun createCollectionController(app: DetectAnyApp): ScanController {
    val host = OfflineCollection(app)
    val local = LocalScanner(
        { app.scanOrchestrator.scan(it) },
        { app.scanOrchestrator.signatureDbVersion.intValue },
        { app.scanOrchestrator.importSignatureUpdate(it) },
    )
    return ScanController(local, mapOf(ScanTier.L1 to host::quick, ScanTier.L2 to host::full))
}

/** Process-local SDKs. Only aggregate numbers survive the call. */
private class OfflineCollection(private val app: DetectAnyApp) {
    private val quickSdk by lazy {
        val db = BundledSignatureDb.db
        require(db.version == 26L)
        // The frozen v26 quick scope uses the final four path entries and non-service properties.
        // The SDK verifies the ordered target digest before performing any reads.
        val targets = db.properties.filterNot { it.keyPrefix.startsWith("init.svc.") }
        QuickCollectorSdk.v26(db.paths.takeLast(4).map { it.path }, targets.map { it.keyPrefix },
            targets.mapNotNull { it.valueContains }.single())
    }

    private val fullSdk by lazy { createOfflineFullSdk(app) }

    private fun LocalCollection<*>.receipt(): CollectionReceipt? =
        if (envelope == null) null else CollectionReceipt(payloads, planned, requestBytes, collectUs)

    fun quick(): CollectionReceipt? = quickSdk.collectLocal().receipt()

    fun full(): CollectionReceipt? = fullSdk.collectLocal().receipt()
}

internal fun createOfflineFullSdk(app: DetectAnyApp): FullCollectorSdk {
    val entries = BundledSignatureDb.toEntries()
    val extra = AndroidFullReaders.platform(app, publicVirtualTable(), LocalServiceTargets(OFFLINE_PROFILE)) +
        AndroidFullReaders.screen(app, screenSession) +
        AndroidFullReaders.guard(app)
    val profiles = BundledSignatureDb.db.systemCas
    val names = profiles.map { it.framework }.sorted()
    val matcher = SystemCaProfiles(profiles)
    val certificates = MountMemoryTargets.CertificateReader {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val result = readSystemCertificates(store, matcher::match)
        MountMemoryTargets.Certificates(result.complete, result.profiles.map { names.indexOf(it) + 1 })
    }
    return AndroidFullReaders.v26Offline(
        OFFLINE_PROFILE, entries.paths.map { it.path }, entries.sockets.map { it.name },
        entries.properties.map { AndroidFullReaders.Predicate(it.keyPrefix, it.valueContains) },
        app, extendedTable(), behaviorTable(),
        LocalAppTargets(OFFLINE_PROFILE, emptyList()),
        publicInstrumentTable(), certificates = certificates, additional = extra,
    )
}
