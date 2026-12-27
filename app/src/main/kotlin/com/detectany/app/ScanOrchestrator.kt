package com.detectany.app

import android.content.Context
import com.detectany.collectors.appfp.AppFingerprintCollector
import com.detectany.collectors.behaviorcheck.AccessibilityPolicy
import com.detectany.collectors.behavior.BehaviorCollector
import com.detectany.collectors.codeintegrity.CodeIntegrityCollector
import com.detectany.collectors.endpoints.EndpointCollector
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.collectors.props.PropertyCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.data.signature.OnlineChannel
import com.detectany.data.signature.SignatureStore
import com.detectany.data.signature.SignedUpdateStore
import com.detectany.data.signature.SystemCaProfiles
import com.detectany.selfguard.SelfGuardService
import java.io.File

/**
 * Wire collectors from a single signature snapshot.
 */
class ScanOrchestrator internal constructor(
    context: Context,
    private val observe: ((Collector) -> Collector)?,
    private val mountInfoReader: () -> List<String>,
) {
    internal constructor(context: Context, mountInfoReader: () -> List<String>) :
        this(context, null, mountInfoReader)

    constructor(context: Context) : this(context, { File("/proc/self/mountinfo").readLines() })

    internal companion object {
        // Define the expected set independently of registration so missing collectors affect
        // coverage.
        private val quick = setOf(CollectorId.C1_PATH, CollectorId.C3_PROPERTY)
        private val full = setOf(
            CollectorId.C1_PATH, CollectorId.C2_MOUNT, CollectorId.C3_PROPERTY,
            CollectorId.C4_ENDPOINT, CollectorId.C5_APP_FINGERPRINT, CollectorId.C6_MEMORY_MAP,
            CollectorId.C7_CODE_INTEGRITY, CollectorId.C8_BEHAVIOR, CollectorId.C9_INSTRUMENTATION,
            CollectorId.C10_VIRTUAL_ENV, CollectorId.C11_BEHAVIORAL, CollectorId.C12_SCREEN_SHARE,
        )
        private val deep = full + CollectorId.C13_ATTESTATION

        fun expectedCollectors(tier: ScanTier) = when (tier) {
            ScanTier.L1 -> quick
            ScanTier.L2 -> full
            ScanTier.L3 -> deep
        }
    }

    private val appContext = context.applicationContext
    private val localLists = if (BuildConfig.DEBUG &&
        appContext.assets.list("")?.contains("risk-apps.json") == true
    ) {
        appContext.assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
    } else LocalAppLists.EMPTY

    /**
     * Start from bundled data and enable signed updates only with a configured trust key.
     */
    private val configuredSignatureKey: String = BuildConfig.DA_SIGNATURE_PUBKEY_B64

    /**
     * Distinguish a missing key from invalid configuration in diagnostics.
     */
    private val signatureVerifier: com.detectany.data.signature.SignatureVerifier? =
        configuredSignatureKey.takeIf { it.isNotBlank() }?.let { key ->
            runCatching { com.detectany.data.signature.SignatureVerifier(key) }
                .onFailure { android.util.Log.e("SIG", "configured signature key is unusable", it) }
                .getOrNull()
        }
    private val signatureStore = SignatureStore(
        verifier = signatureVerifier,
        channelUnavailableReason = when {
            signatureVerifier != null || configuredSignatureKey.isBlank() -> null
            else -> "update channel unavailable: DA_SIGNATURE_PUBKEY_B64 is set but is not a valid Ed25519 public key"
        },
    )

    /** Reverify the local envelope chain on startup. */
    private val signatureUpdateStore = SignedUpdateStore(
        File(File(appContext.noBackupFilesDir, "signature"), "update.json"),
    )

    /**
     * Expose the effective version after applying updates.
     */
    val signatureDbVersion = androidx.compose.runtime.mutableIntStateOf(BundledSignatureDb.db.version.toInt())
    private val selfGuard = SelfGuardService.fromContext(appContext)

    /**
     * Load both bundled Google trust anchors.
     */
    private val attestationRoots: List<java.security.cert.X509Certificate> = runCatching {
        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
        listOf("attestation_root_rsa.pem", "attestation_root_ecdsa.pem").flatMap { name ->
            appContext.assets.open(name).use { input ->
                cf.generateCertificates(input).filterIsInstance<java.security.cert.X509Certificate>()
            }
        }
    }.getOrDefault(emptyList()).also {
        android.util.Log.e("AROOT", "roots loaded: " + it.size + " rsa=" + it.count { r -> r.publicKey.algorithm == "RSA" })
    }

    /**
     * Include hardware key attestation only in L3. Missing anchors degrade verification.
     */
    private val attestationCollector = com.detectany.feature.attestation.AttestationCollector(
        service = com.detectany.feature.attestation.AttestationService(
            verifier = com.detectany.feature.attestation.AttestationVerifier(attestationRoots),
            // Use the revocation store to handle network failures and offline snapshots.
            crl = com.detectany.feature.attestation.CrlStore(
                fetcher = { url -> com.detectany.feature.attestation.HttpCrlFetcher.fetch(url) },
                snapshotStore = com.detectany.feature.attestation.FileSnapshotStore(
                    File(File(appContext.noBackupFilesDir, "crl"), "status.json"),
                ),
            ),
            firstApiLevel = {
                runCatching {
                    com.detectany.core.nativeplatform.PropJni.propGet("ro.product.first_api_level")?.toIntOrNull()
                }.getOrNull()
            },
            ownPackageName = appContext.packageName,
            ownSignerDigest = { com.detectany.selfguard.SelfGuardService.computeSignatureDigest(appContext) },
            crossInput = com.detectany.feature.attestation.AttestationVerifier.CrossInput.fromSystem(
                model = android.os.Build.MODEL,
                flashLocked = runCatching { com.detectany.core.nativeplatform.PropJni.propGet("ro.boot.flash.locked") }.getOrNull(),
                patch = android.os.Build.VERSION.SECURITY_PATCH,
                bootState = runCatching { com.detectany.core.nativeplatform.PropJni.propGet("ro.boot.verifiedbootstate") }.getOrNull(),
            ),
        ),
    )

    init {
        // Restore signatures before constructing collectors.
        when (val loaded = signatureUpdateStore.load(signatureStore)) {
            is SignedUpdateStore.Loaded.Applied -> {
                signatureDbVersion.intValue = loaded.version.toInt()
                android.util.Log.i("SIG", "signature db restored from disk: v${loaded.version}" + (loaded.note?.let { " ($it)" } ?: ""))
            }
            is SignedUpdateStore.Loaded.Ignored -> android.util.Log.w("SIG", "persisted signature updates not loaded: ${loaded.reason}")
            SignedUpdateStore.Loaded.Absent -> Unit
        }
    }

    @Volatile
    private var engine: DetectionEngine = buildEngine()

    init {
        refreshSignaturesOnline()
    }

    private fun buildEngine(): DetectionEngine = DetectionEngine(
        collectors = buildCollectors(),
        rules = RulesEngine(BundledRuleSet.ruleSet),
        attestationCollector = attestationCollector,
        expectedCollectors = ::expectedCollectors,
    )

    /**
     * Serialize imports with persistence and engine replacement to keep the replay chain consistent.
     */
    @Synchronized
    fun importSignatureUpdate(jsonText: String): String =
        applyImport(listOf(jsonText), com.detectany.feature.report.SignatureImport(signatureStore).importAll(listOf(jsonText)))

    /** Use the same import path for ordered batches and individual envelopes. */
    @Synchronized
    fun importSignatureUpdates(jsonTexts: List<String>): String =
        if (jsonTexts.isEmpty()) "Import rejected: nothing to import"
        else applyImport(jsonTexts, com.detectany.feature.report.SignatureImport(signatureStore).importAll(jsonTexts))

    /** Caller holds the lock. Persist accepted envelopes before rebuilding once. */
    private fun applyImport(jsonTexts: List<String>, outcome: com.detectany.feature.report.SignatureImport.Outcome): String {
        val applied = outcome.appliedVersions
        // Append verified envelopes for replay on next launch.
        applied.indices.forEach { signatureUpdateStore.save(jsonTexts[it]) }
        if (applied.isEmpty()) return "Import rejected: ${outcome.stopReason}"
        signatureDbVersion.intValue = signatureStore.current().version.toInt()
        rebuildEngine()
        val count = if (applied.size > 1) ", ${applied.size} envelopes" else ""
        val stopped = outcome.stopReason?.let { "; stopped: $it" } ?: ""
        return "Signatures updated to v${applied.last()} (effective immediately)$count$stopped"
    }

    @Synchronized
    private fun rebuildEngine() {
        val old = engine
        engine = buildEngine()
        old.shutdown() // Finish previously submitted work while rejecting new submissions.
    }

    /**
     * Check for updates once per process when an update URL is configured.
     */
    private fun refreshSignaturesOnline() {
        val url = BuildConfig.DA_SIGNATURE_UPDATE_URL
        if (url.isBlank()) return
        Thread {
            runCatching {
                val indexUrl = java.net.URI(url)
                when (val document = OnlineChannel.parseDocument(OnlineChannel.fetchText(url, OnlineChannel.MAX_INDEX_BYTES))) {
                    is OnlineChannel.Document.Envelope -> importSignatureUpdates(listOf(document.json))
                    is OnlineChannel.Document.Index -> {
                        val chain = OnlineChannel.fetchChain(document, signatureStore.current().version, indexUrl)
                        when {
                            chain.envelopes.isEmpty() && chain.failure == null -> "Already up to date"
                            else -> importSignatureUpdates(chain.envelopes) + (chain.failure?.let { "; fetching stopped: $it" } ?: "")
                        }
                    }
                }
            }
                .onSuccess { outcome ->
                    when {
                        outcome == "Already up to date" -> android.util.Log.i("SIG", "online signature refresh: already up to date")
                        // Rechecking a single envelope often returns the installed version.
                        outcome.startsWith("Import rejected") && outcome.contains("version regression") ->
                            android.util.Log.i("SIG", "online signature refresh: already up to date")
                        // Log rejected updates so silent refresh failures can be diagnosed.
                        outcome.startsWith("Import rejected") -> android.util.Log.w("SIG", "online signature refresh: $outcome")
                        else -> android.util.Log.i("SIG", "online signature refresh: $outcome")
                    }
                }
                .onFailure { android.util.Log.w("SIG", "online signature refresh unavailable: ${it.javaClass.simpleName}") }
        }.apply {
            isDaemon = true
            name = "DetectAny-SigRefresh"
        }.start()
    }

    internal fun signatureSnapshot() = signatureStore.current()

    private fun buildCollectors(): List<Collector> {
        val db = signatureSnapshot()
        val entries = localLists.collectorEntries(db)
        val caProfiles = db.systemCas.takeIf { it.isNotEmpty() }?.let { SystemCaProfiles(it)::match }
        return listOf(
            PathProbeCollector(paths = entries.paths).let { observe?.invoke(it) ?: it },
            MountCollector(
                mountInfoReader = mountInfoReader,
                fsEntries = entries.filesystems,
                pathEntries = entries.paths,
                overlaySources = db.overlaySources,
                mountPair = entries.mountPair,
                mountChecks = entries.mountChecks,
                baselineLookup = { model -> entries.deviceBaselines.firstOrNull { it.model == model } },
                caMatcher = caProfiles,
            ).let { observe?.invoke(it) ?: it },
            PropertyCollector(signatureEntries = entries.properties).let { observe?.invoke(it) ?: it },
            EndpointCollector(entries = entries.sockets).let { observe?.invoke(it) ?: it },
            AppFingerprintCollector.fromContext(appContext, entries.apps).let { observe?.invoke(it) ?: it },
            MemoryMapCollector(installation = {
                appContext.applicationInfo.let { it.sourceDir to it.splitSourceDirs }
            }).let { observe?.invoke(it) ?: it },
            CodeIntegrityCollector(ownLib = { CodeIntegrityCollector.locateOwnLib(appContext) })
                .let { observe?.invoke(it) ?: it },
            BehaviorCollector(BundledSignatureDb.toSupercallSpecs(db)).let { observe?.invoke(it) ?: it },
            com.detectany.collectors.instrumentprobe.InstrumentProbeCollector().let { observe?.invoke(it) ?: it },
            com.detectany.collectors.virtualenv.VirtualEnvCollector(appContext).let { observe?.invoke(it) ?: it },
            com.detectany.collectors.behaviorcheck.BehaviorCheckCollector(
                appContext,
                AccessibilityPolicy(localLists.automationPackages, localLists.componentMarkers, localLists.accessibilityAllowlist),
            ).let { observe?.invoke(it) ?: it },
            com.detectany.collectors.screenshare.ScreenShareCollector(appContext, localLists.remoteDesktop)
                .let { observe?.invoke(it) ?: it },
        )
    }

    val selfGuardConfigured: Boolean get() = selfGuard.integrityConfigured

    internal class ScanTimings {
        var inspection: SelfGuardService.Inspection? = null
        val tasks = DetectionEngine.Timings()
        var guardNs = 0L
    }

    fun scan(tier: ScanTier): DetectionEngine.ScanReport = scan(tier, null)

    internal fun scan(tier: ScanTier, timings: ScanTimings?): DetectionEngine.ScanReport {
        val input = ScanInput(
            tier = tier,
            apiLevel = android.os.Build.VERSION.SDK_INT,
            targetSdk = appContext.applicationInfo.targetSdkVersion,
            kernelRelease = System.getProperty("os.version"),
            abi = android.os.Build.SUPPORTED_ABIS.firstOrNull(),
        )
        // Include self-protection findings in the verdict.
        val start = if (timings != null) System.nanoTime() else 0L
        val inspection = selfGuard.inspectWithStatus()
        if (timings != null) {
            timings.guardNs = System.nanoTime() - start
            timings.inspection = inspection.takeIf { observe != null && tier == ScanTier.L2 }
        }
        return engine.scan(input, tier, inspection.findings, timings?.tasks)
            .copy(traceReadable = inspection.traceReadable)
    }
}
