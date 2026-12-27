package com.detectany.app

import com.detectany.collectors.fsprobe.LayoutCapture
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.collectors.fsprobe.MountRelations
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SignatureDb
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.engine.MountAdmission
import com.detectany.engine.MountLayoutFacts
import com.detectany.engine.MountRoundFacts
import com.detectany.engine.MountStrategy
import com.detectany.protocol.mounttrial.CaState
import com.detectany.protocol.mounttrial.Comparison
import com.detectany.protocol.mounttrial.CompilerFact
import com.detectany.protocol.mounttrial.LayerShape
import com.detectany.protocol.mounttrial.MountLayout
import com.detectany.protocol.mounttrial.OverlayFact
import com.detectany.protocol.mounttrial.OverlaySource
import com.detectany.protocol.mounttrial.MountRound
import com.detectany.protocol.mounttrial.MountSample
import com.detectany.protocol.mounttrial.MountView
import com.detectany.protocol.mounttrial.PartitionCheck
import com.detectany.protocol.mounttrial.Registration

/** Test-only C2 comparison. The target and model baseline never enter the encoded sample. */
internal object MountTrial {
    private val approved = BundledSignatureDb.db
    private val entries = BundledSignatureDb.toEntries(approved)
    val target = entries.filesystems.single()
    private val strategy = MountStrategy(target.id, target.framework)

    fun observe(collector: MountCollector): MountCollector.Observed = collector.observeOnce(target)

    fun encode(round: MountCollector.Observed, db: SignatureDb): ByteArray =
        sample(round, db).toByteArray().also { check(it.size <= 32) }

    private fun sample(round: MountCollector.Observed, db: SignatureDb): MountSample {
        require(db.version == 26L && approved.version == db.version && db.filesystems == approved.filesystems &&
            db.deviceBaselines == approved.deviceBaselines && db.mountChecks == approved.mountChecks)
        val facts = checkNotNull(round.observation)
        val sample = MountSample.newBuilder().setVersion(1)
            .setView(MountView.valueOf("VIEW_" + facts.snapshot.name))
            .setRegistration(Registration.valueOf(facts.registration.name))
        facts.count?.let { sample.count = it }
        return sample.build()
    }

    fun compare(bytes: ByteArray, minimum: Int?, legacy: CollectorResult) {
        val actual = strategy.evaluate(MountAdmission.validate(bytes), minimum)
        verify(legacy, actual, false)
    }

    /** One comparison per trusted local snapshot. No client-supplied names select a rule. */
    class Extended(private val model: String) {
        private val baseline = entries.deviceBaselines.singleOrNull { it.model == model }
        private val names = approved.systemCas.map { it.framework }.sorted()
        private val profile = MountRoundFacts.Profile(baseline?.mountCountMin,
            baseline?.stDev?.keys?.toList().orEmpty(), names)
        private lateinit var bound: MountCollector.Observed

        fun observe(collector: MountCollector): MountCollector.Observed {
            check(!::bound.isInitialized)
            return collector.observeRelations(target, baseline, names).also { bound = it }
        }

        fun observeLayout(collector: MountCollector): MountCollector.Observed {
            check(!::bound.isInitialized)
            return collector.observeLayout(entries, baseline, names, approved.overlaySources).also { bound = it }
        }

        private fun relation(value: MountRelations.Comparison) = when (value) {
            MountRelations.Comparison.UNAVAILABLE -> Comparison.READ_UNAVAILABLE
            else -> Comparison.valueOf(value.name)
        }

        fun encode(db: SignatureDb): ByteArray = round(db).toByteArray().also { check(it.size <= 96) }

        private fun round(db: SignatureDb): MountRound {
            val current = db.deviceBaselines.singleOrNull { it.model == model }
            require(db.systemCas == approved.systemCas && current?.stDev?.keys?.toList() ==
                baseline?.stDev?.keys?.toList())
            val facts = checkNotNull(bound.relations)
            val message = MountRound.newBuilder().setVersion(2).setSample(sample(bound, db))
                .addAllDevices(facts.devices.map(::relation))
                .setCaState(CaState.valueOf("CA_" + facts.caState.name))
                .addAllCaSlots(facts.caSlots)
            for ((slot, value) in facts.partitions) {
                message.addPartitions(PartitionCheck.newBuilder().setSlot(slot).setRelation(relation(value)))
            }
            return message.build()
        }

        fun encodeLayout(db: SignatureDb): ByteArray {
            require(db.mountPair == approved.mountPair && db.mountPairAlternates == approved.mountPairAlternates &&
                db.overlaySources == approved.overlaySources && db.paths == approved.paths)
            val facts = checkNotNull(bound.layout)
            val message = MountLayout.newBuilder().setVersion(3).setRound(round(db))
                .setCaDirectory(facts.caDirectory).setSourceCount(facts.sourceCount).setDebugCount(facts.debugCount)
                .setPair(facts.pair).setLayoutPoint(facts.layoutPoint).setShapeConfirmed(facts.shapeConfirmed)
                .setEtcDeclared(facts.etcDeclared).setOverlayConfirmed(facts.overlayConfirmed)
            for (row in facts.overlays) {
                message.addOverlays(OverlayFact.newBuilder().setSource(OverlaySource.valueOf(row.source.name))
                    .setLayers(LayerShape.valueOf(row.layers.name)).setStockShape(row.stockShape))
            }
            for (candidate in facts.compilers) {
                message.addCompilers(CompilerFact.newBuilder().setSlot(candidate.slot)
                    .setCorroborated(candidate.corroborated))
            }
            return message.build().toByteArray().also { check(it.size <= 1024) }
        }

        val layoutProfile = MountLayoutFacts.Profile(profile, checkNotNull(entries.mountPair).framework,
                checkNotNull(entries.paths.single { it.id == "path.debug_ramdisk.magisk" }.framework),
                LayoutCapture.compilerTargets(entries.paths).map {
                    MountLayoutFacts.Target(checkNotNull(it.framework), it.category.name)
                })

        fun compareLayout(bytes: ByteArray, legacy: CollectorResult, full: SdkSnapshots? = null) {
            check(legacy.collector == CollectorId.C2_MOUNT)
            val layout = checkNotNull(bound.layout)
            val facts = MountAdmission.validateLayout(bytes, layoutProfile)
            check(facts.overlays.size == layout.overlays.size)
            if (full != null) {
                val ids = layout.overlays.indices.map { layout.localOverlayRule(it + 1) }
                full.add(Slot.MOUNTS, bytes, ids.map { ids.indexOf(it) + 1 }, emptyList(),
                    ids.indices.map { layout.sharedGroup(it + 1) })
            }
            val actual = strategy.evaluateLayout(facts)
            check(legacy.findings.size == actual.size) { "C2 finding count differs" }
            val roots = mutableMapOf<String, String>()
            actual.forEachIndexed { index, match ->
                val old = legacy.findings[index]
                val id = if (match.overlaySlot == 0) match.id else {
                    check(match.id == "mount.overlay")
                    layout.localOverlayRule(match.overlaySlot)
                }
                check(old.ruleId == id && old.confidence.name == match.grade && old.category.name == match.category &&
                    old.framework == match.framework) { "C2 finding differs at index $index" }
                if (match.rootEvidence) roots["root.$index"] = id
            }
            check(legacy.meta.filterKeys { it.startsWith("root.") } == roots) { "C2 root evidence differs" }
        }

        fun compare(bytes: ByteArray, legacy: CollectorResult): MountRoundFacts {
            val facts = MountAdmission.validateRound(bytes, profile)
            verify(legacy, strategy.evaluateRound(facts), true)
            return facts
        }
    }

    private fun verify(legacy: CollectorResult, actual: List<MountStrategy.Match>, extended: Boolean) {
        check(legacy.collector == CollectorId.C2_MOUNT)
        val expected = legacy.findings.filter {
            val id = it.ruleId
            id == MountStrategy.LOW_COUNT.id || id == target.id ||
                extended && (id.startsWith("mount.stdev_deviation.") ||
                    id.startsWith("mount.fstype_cross.") || id.startsWith("system_ca."))
        }
        check(expected.size == actual.size)
        expected.zip(actual).forEach { (old, current) ->
            check(old.ruleId == current.id && old.confidence.name == current.grade &&
                old.category.name == current.category && old.framework == current.framework)
        }
    }
}
