package com.detectany.app

import com.detectany.collectors.appfp.AppFingerprintCollector
import com.detectany.collectors.endpoints.EndpointCollector
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.collectors.memmap.MemoryMapCollector
import com.detectany.collectors.props.FullPropertyObservation
import com.detectany.collectors.props.PropertyCollector
import com.detectany.protocol.AndroidFullV1
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.v1.SessionGrant
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.engine.isAppListEvidence
import com.detectany.core.model.*
import com.detectany.core.rules.BundledRuleSet
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.data.signature.SignatureDb
import com.detectany.engine.*
import com.detectany.feature.report.ReportPresenter
import com.detectany.protocol.platformtrial.FullPaths
import com.detectany.protocol.platformtrial.FullProperties
import com.detectany.selfguard.SelfGuardService
import com.google.protobuf.ByteString
import java.security.SecureRandom

/** One in-process L2 differential test. Original findings are used only by comparison assertions. */
internal class FullTrial(local: LocalAppLists, model: String, tableAllowed: Boolean) {
    private val approved = BundledSignatureDb.db
    private val entries = local.collectorEntries(approved)
    private val mounts = MountTrial.Extended(model)
    private val endpoint = EndpointTrial(tableAllowed)
    private val apps = AppTrial(entries.apps)
    private val runtime = RuntimeTrial()
    private val platform = PlatformTrial()
    private lateinit var paths: ObservedRound<List<Int>>
    private lateinit var props: ObservedRound<FullPropertyObservation>
    private lateinit var memory: MemoryMapCollector.Observed
    private val registered = mutableSetOf<CollectorId>()
    private val random = SecureRandom()
    private fun id(size: Int) = ByteString.copyFrom(ByteArray(size).also(random::nextBytes))
    private val request = id(16)
    val profile = profile(random.nextInt(Int.MAX_VALUE) + 1)
    private val grant = SessionGrant.newBuilder().setPlan(AndroidFullV1.plan(profile.configuration))
        .setSessionId(id(16)).setScanId(id(16)).setChallenge(id(32))
        .setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(10000)
        .addAllItems(AndroidFullV1.ITEMS).build()
    private val start = System.nanoTime()
    private fun now() = 1 + (System.nanoTime() - start) / 1_000_000
    private val full = SdkSnapshots(request, grant, profile.configuration, now())

    fun observe(source: Collector): Collector {
        check(registered.add(source.id))
        return when (source) {
            is PathProbeCollector -> source.observeFull(entries.paths).also { paths = it }
            is PropertyCollector -> source.observeFull(entries.properties).also { props = it }
            is MountCollector -> mounts.observeLayout(source)
            is EndpointCollector -> endpoint.observe(source)
            is AppFingerprintCollector -> apps.observe(source)
            is MemoryMapCollector -> source.observeOnce().also { memory = it }
            else -> platform.observe(runtime.observe(source)).also { check(it !== source) }
        }
    }

    private fun profile(configuration: Int): FullBatch.Profile {
        require(approved.version == 26L && BundledRuleSet.ruleSet.version == 4L)
        val paths = entries.paths.map {
            val kind = when {
                it.path.startsWith("/data/data/") || it.path.startsWith("/data/user/") -> FullFacts.Kind.APP_PATH
                it.path.substringBeforeLast('/') == "/sys/module" -> FullFacts.Kind.MODULE
                it.id.startsWith("path.su.") -> FullFacts.Kind.EXECUTABLE
                else -> FullFacts.Kind.PATH
            }
            FullFacts.Target(it.id, it.confidence.name, it.category.name, it.framework, kind)
        }
        val properties = entries.properties.map {
            FullFacts.Target(it.id, it.confidence.name, it.category.name, it.framework, FullFacts.Kind.PROPERTY)
        }
        return FullBatch.Profile(configuration, paths, properties, mounts.layoutProfile,
            MountTrial.target.id, MountTrial.target.framework, endpoint.profile, apps.profile)
    }

    private fun projectFullReads() {
        val states = checkNotNull(paths.observation)
        val pathBytes = FullPaths.newBuilder().setVersion(1)
            .setStates(ByteString.copyFrom(ByteArray(states.size) { states[it].toByte() })).build().toByteArray()
        full.add(Slot.PATHS, pathBytes)
        val v = checkNotNull(props.observation)
        val bytes = FullProperties.newBuilder().setVersion(1).addAllPredicates(v.matches).addAllPairs(v.relations)
            .setBoot(v.boot).setResidue(v.residue).setDebug(v.debug).setTestKeys(v.testKeys)
            .addAllAreas(v.areas).build().toByteArray()
        full.add(Slot.PROPERTIES, bytes)
    }

    data class Metrics(val bytes: Int, val admissionUs: Long, val scoringUs: Long)

    fun compare(db: SignatureDb, report: DetectionEngine.ScanReport, guard: SelfGuardService.Inspection): Metrics {
        require(db == approved && report.tier == ScanTier.L2 && report.coverage.planValid)
        check(report.coverage.collectors.map { it.id }.toSet() == registered)
        check(report.coverage.collectors.none { it.reason.name == "TIMEOUT" })
        fun row(id: CollectorId) = report.collectorResults.single { it.collector == id }
        projectFullReads()
        mounts.compareLayout(mounts.encodeLayout(db), row(CollectorId.C2_MOUNT), full)
        endpoint.compare(endpoint.encode(db).also { full.add(Slot.ENDPOINTS, it) }, row(CollectorId.C4_ENDPOINT))
        apps.compare(apps.encode(entries.apps).also { full.add(Slot.APPS, it) }, row(CollectorId.C5_APP_FINGERPRINT))
        MemoryTrial.compare(MemoryTrial.encode(memory).also { full.add(Slot.MEMORY, it) }, row(CollectorId.C6_MEMORY_MAP))
        runtime.compareCode(runtime.encodeCode().also { full.add(Slot.CODE, it) }, row(CollectorId.C7_CODE_INTEGRITY))
        runtime.compareBehavior(runtime.encodeBehavior(db).also { full.add(Slot.BEHAVIOR, it) }, row(CollectorId.C8_BEHAVIOR))
        runtime.compareInstrument(runtime.encodeInstrument().also { full.add(Slot.INSTRUMENT, it) },
            row(CollectorId.C9_INSTRUMENTATION))
        platform.compare(report.collectorResults, guard, report.extraFindings, full)
        val bytes = full.finish(now())
        val encoded = System.nanoTime()
        val batch = FullIngress.validate(bytes, request, grant, now(), profile)
        val admitted = System.nanoTime()
        check(!batch.unplanned && batch.gaps.isEmpty()) { "Incomplete L2 projection" }
        val decision = FullStrategy.evaluate(batch).decision
        val scan = batch.scanId()
        val summary = SummaryFormatter().format(decision, SummaryFormatter.Access.BUSINESS_V1)
        val scored = System.nanoTime()
        val original = ReportPresenter.present(report)
        val risk = checkNotNull(summary.risk)
        check(summary.coverage.name == report.coverage.state.name) { "Coverage differs" }
        check(risk.score == original.riskScore && risk.conclusive == original.conclusive) { "Verdict differs" }
        check((risk.rating?.name ?: "INSUFFICIENT") == original.summary.rating.name) { "Rating differs" }
        check(risk.codes.map { "R$it" } == original.riskTypes.map { it.code }) { "Public code order differs" }
        check(decision.domains.size == original.frameworkScores.size &&
            platform.originalDomains(decision.domains) == original.frameworkScores) { "Domain weights differ" }
        val visible = report.findings.filterNot { it.isAppListEvidence }
        check(decision.evidence.size == visible.size)
        decision.evidence.forEachIndexed { i, evidence ->
            check(evidence.grade == visible[i].confidence.name && evidence.category == visible[i].category.name)
        }
        val audit = TraceFormatter().format(decision, TraceFormatter.Context(scan, TraceFormatter.Audience.AUDIT,
            TraceFormatter.Audience.AUDIT, 1, TraceFormatter.Language.EN,
            decision.evidence.flatMap { it.references }.toSet()))
        check(audit.references.size == visible.size)
        for (hit in original.riskTypes) {
            val indices = hit.evidenceIndices.map { index -> index - original.appListEvidence.count { it < index } }
            check(audit.indices[hit.code.drop(1).toInt()] == indices) { "Evidence references differ" }
        }
        return Metrics(bytes.size, (admitted - encoded) / 1000L, (scored - admitted) / 1000L)
    }
}
