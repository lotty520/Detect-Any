package com.detectany.app

import android.content.Context
import com.detectany.collectors.appfp.AppFingerprintCollector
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
import com.detectany.data.signature.OnlineChannel
import com.detectany.data.signature.SignatureStore
import com.detectany.data.signature.SignedUpdateStore
import com.detectany.selfguard.SelfGuardService
import java.io.File

/**
 * APP 装配层：特征数据驱动装配全部采集器（specs/signal-collection：新框架只改数据）。
 */
class ScanOrchestrator(context: Context) {

    internal companion object {
        // 与注册列表独立，漏装采集器时仍保留预期分母。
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

    /**
     * 特征库：内置基线 + 更新通道（2026-12-14 审计修复接线）。
     * 公钥经 Gradle 属性 DA_SIGNATURE_PUBKEY_B64 → BuildConfig 注入；未配置 = 仅内置基线
     * （导入与在线更新一律被 SignatureStore 拒绝，与接线前行为一致）。
     */
    private val configuredSignatureKey: String = BuildConfig.DA_SIGNATURE_PUBKEY_B64

    /**
     * null = 公钥未配置，或配置了但不可用（坏 base64 / 非 Ed25519 SPKI）。
     * 后者记日志并作为独立原因透出——不混同于「未配置」，否则排查方向全错。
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

    /** 已应用信封的落盘副本（app 私有目录）：启动时重验恢复；磁盘内容不可信。 */
    private val signatureUpdateStore = SignedUpdateStore(
        File(File(appContext.noBackupFilesDir, "signature"), "update.json"),
    )

    /**
     * 当前生效的特征库版本（内置 + 已应用的热更新）。Compose 快照状态：在线刷新由后台线程发起、
     * 不经 UI，版本变化后界面据此自动重绘。此前界面读的是 BundledSignatureDb.db.version——
     * 热更新生效后仍显示内置版本，真机上无从确认更新是否落地。
     */
    val signatureDbVersion = androidx.compose.runtime.mutableIntStateOf(BundledSignatureDb.db.version.toInt())
    // 自保护：release 走 native XOR 分散常量（发布装配替换真值）；
    // debug 构建占位常量必然不匹配 → 以当前构建实测值为预期（机制由 SelfGuardSmokeTest 专项覆盖）
    private val selfGuard: SelfGuardService =
        if (BuildConfig.DEBUG) {
            SelfGuardService(
                signatureSha256 = { runCatching { SelfGuardService.computeSignatureDigest(appContext) }.getOrNull() },
                dexCrc = { runCatching { SelfGuardService.computeDexCrc(appContext) }.getOrNull() },
                expectedSignature = { runCatching { SelfGuardService.computeSignatureDigest(appContext) }.getOrNull() ?: ByteArray(32) },
                expectedDexCrc = { runCatching { SelfGuardService.computeDexCrc(appContext) }.getOrNull() ?: -1L },
            )
        } else {
            // release：native 占位常量门生效（真值装配前防 repackaged 误报）
            SelfGuardService.fromContext(appContext).let { svc ->
                SelfGuardService(
                    signatureSha256 = { runCatching { SelfGuardService.computeSignatureDigest(appContext) }.getOrNull() },
                    dexCrc = { runCatching { SelfGuardService.computeDexCrc(appContext) }.getOrNull() },
                    useNativePlaceholderGate = true,
                )
            }
        }

    private val entries get() = BundledSignatureDb.toEntries(signatureStore.current())

    /** Google 双根信任锚（P2 收尾，2026-11-11）：assets 内置 RSA 2016 + ECDSA P-384
     *  双根（源：android.googleapis.com/attestation/root），L3 从形式降级转为实质判定。 */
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

    /** P2-1（2026-11-11）：C13 硬件证明采集器（L3 专用）。
     *  锚点：assets 双根（加载失败时空锚 → Rejected 降级路径，不误报）。 */
    private val attestationCollector = com.detectany.feature.attestation.AttestationCollector(
        service = com.detectany.feature.attestation.AttestationService(
            verifier = com.detectany.feature.attestation.AttestationVerifier(attestationRoots),
            // P2-3 在线通道（2026-11-16）：真实 HTTP 拉取（失败由 CrlStore 降级，不阻断扫描）。
            // 2026-12-14：快照落盘到私有目录（此前为 Noop——离线即空集）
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
            crossInput = com.detectany.feature.attestation.AttestationVerifier.CrossInput(claimedModel = android.os.Build.MODEL),
        ),
    )

    init {
        // 必须先于引擎装配：采集器在构造时读取当前特征库快照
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
     * 特征文件导入（specs：装载即生效——导入后原位重建引擎与采集器）。
     * UI 导入与在线刷新线程都走同一入口，加锁使「装载 → 追加落盘 → 重建引擎」对两者原子：
     * 装载与落盘之间若插入另一次装载，链序就与实际应用序不一致，重启回放即断链。
     */
    @Synchronized
    fun importSignatureUpdate(jsonText: String): String =
        applyImport(listOf(jsonText), com.detectany.feature.report.SignatureImport(signatureStore).importAll(listOf(jsonText)))

    /** 按序装载一批信封（在线通道补齐错过的增量）；与单份导入同一管线、同一把锁。 */
    @Synchronized
    fun importSignatureUpdates(jsonTexts: List<String>): String =
        if (jsonTexts.isEmpty()) "Import rejected: nothing to import"
        else applyImport(jsonTexts, com.detectany.feature.report.SignatureImport(signatureStore).importAll(jsonTexts))

    /** MUST 在锁内调用：已装载的信封按序追加落盘，然后只重建一次引擎。 */
    private fun applyImport(jsonTexts: List<String>, outcome: com.detectany.feature.report.SignatureImport.Outcome): String {
        val applied = outcome.appliedVersions
        // 落盘刚经验签装载的信封（追加到信封链）；下次启动逐份重验回放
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
        old.shutdown() // 在途扫描已提交的任务照常跑完；池不再接收新任务
    }

    /**
     * 在线特征更新：仅当发布方配置了 DA_SIGNATURE_UPDATE_URL（非空）时启用；缺省空 = 不联网。
     * 地址可以指向单份信封，也可以指向索引（按版本列出各信封的地址）——索引形态下只拉取高于
     * 当前版本的信封并按序装载，错过中间几版的设备由此补齐（2026-12-15）。
     * 后台线程执行 → 与手动导入同一验签/装载/落盘管线。每进程一次（本类是 Application 级单例）。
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
                        // 单份信封形态下每次启动都会重拉：已是最新是常态，不是问题
                        outcome.startsWith("Import rejected") && outcome.contains("version regression") ->
                            android.util.Log.i("SIG", "online signature refresh: already up to date")
                        // 其余拒绝在线上是静默的：必须留日志（否则「发了更新却没生效」无从排查）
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

    private fun buildCollectors(): List<Collector> = listOf(
        PathProbeCollector(paths = entries.paths),
        MountCollector(fsEntries = entries.filesystems, baselineLookup = { model ->
                entries.deviceBaselines.firstOrNull { it.model == model }
            }),
        PropertyCollector(signatureEntries = entries.properties),
        EndpointCollector(entries = entries.sockets),
        AppFingerprintCollector.fromContext(appContext, entries.apps),
        MemoryMapCollector(),
        CodeIntegrityCollector(ownLib = { CodeIntegrityCollector.locateOwnLib(appContext) }),
        BehaviorCollector(BundledSignatureDb.toSupercallSpecs(signatureStore.current())),
        com.detectany.collectors.instrumentprobe.InstrumentProbeCollector(),
        com.detectany.collectors.virtualenv.VirtualEnvCollector(appContext),
        com.detectany.collectors.behaviorcheck.BehaviorCheckCollector(appContext),
        com.detectany.collectors.screenshare.ScreenShareCollector(appContext),
    )

    /** 诊断暴露：debug 构建应使用运行时预期而非 native 占位常量。 */
    val selfGuardUsesNativeExpected: Boolean get() = !BuildConfig.DEBUG

    fun scan(tier: ScanTier): DetectionEngine.ScanReport {
        val input = ScanInput(
            tier = tier,
            apiLevel = android.os.Build.VERSION.SDK_INT,
            targetSdk = appContext.applicationInfo.targetSdkVersion,
            kernelRelease = System.getProperty("os.version"),
            abi = android.os.Build.SUPPORTED_ABIS.firstOrNull(),
        )
        // 自保护 Finding 并入整体评分（任务 6.3）
        val report = engine.scan(input, tier, extraFindings = selfGuard.inspect())
        if (report.verdict.evidenceVector.isNotEmpty()) {
            android.util.Log.i("DA-FIND", report.verdict.evidenceVector.joinToString(","))
        }
        return report
    }
}
