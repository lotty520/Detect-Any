package com.detectany.app

import com.detectany.collectors.behavior.BehaviorCollector
import com.detectany.collectors.behavior.BehaviorObservation
import com.detectany.collectors.codeintegrity.CodeIntegrityCollector
import com.detectany.collectors.codeintegrity.IntegrityAnalyzer
import com.detectany.collectors.codeintegrity.IntegrityObservation
import com.detectany.collectors.instrumentprobe.C9Analyzer
import com.detectany.collectors.instrumentprobe.InstrumentObservation
import com.detectany.collectors.instrumentprobe.InstrumentProbeCollector
import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.ObservedRound
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SignatureDb
import com.detectany.engine.RuntimeAdmission
import com.detectany.engine.RuntimeFacts
import com.detectany.engine.RuntimeStrategy
import com.detectany.protocol.runtimetrial.*
import com.detectany.protocol.runtimetrial.Comparison as PathComparison

/** One trusted configuration and L2 invocation. Dynamic suffixes are resolved only on this device. */
internal class RuntimeTrial {
    private val approved = BundledSignatureDb.db
    private val specs = BundledSignatureDb.toSupercallSpecs(approved, strict = true)
    private lateinit var code: ObservedRound<IntegrityObservation>
    private lateinit var behavior: ObservedRound<BehaviorObservation>
    private lateinit var instrument: ObservedRound<InstrumentObservation>
    private lateinit var local: InstrumentProbeCollector
    private val channels = listOf("mapsRead", "threadsRead", "rwxRead", "externalRead", "glibRead", "endpointRead")

    fun observe(source: Collector): Collector = when (source) {
        is CodeIntegrityCollector -> {
            check(!::code.isInitialized)
            source.observeOnce().also { code = it }
        }
        is BehaviorCollector -> {
            check(!::behavior.isInitialized)
            source.observeOnce(specs).also { behavior = it }
        }
        is InstrumentProbeCollector -> {
            check(!::instrument.isInitialized)
            local = source
            source.observeOnce().also { instrument = it }
        }
        else -> source
    }

    fun encodeCode(): ByteArray {
        val facts = checkNotNull(code.observation)
        val sample = IntegritySample.newBuilder().setVersion(1)
            .setState(CodeState.valueOf("CODESTATE_" + facts.state.name))
            .addAllEntries(facts.entries.map { Entry.valueOf("ENTRY_" + it.name) })
            .setRelocations(facts.relocations)
        for (slot in facts.slots) {
            sample.addSlots(ImportSlot.newBuilder().setSymbol(slot.symbol)
                .setTarget(com.detectany.protocol.runtimetrial.Target.valueOf("TARGET_" + slot.target.name)))
        }
        return sample.build().toByteArray().also { check(it.size <= 512) }
    }

    fun encodeBehavior(db: SignatureDb): ByteArray {
        require(db.version == 26L && db.version == approved.version && db.supercalls == approved.supercalls)
        val facts = checkNotNull(behavior.observation)
        return BehaviorSample.newBuilder().setVersion(1).setFailed(facts.failed)
            .setAbi(Abi.valueOf("ABI_" + facts.abi.name))
            .setChannel(Channel.valueOf("CHANNEL_" + facts.channel.name))
            .addAllDescriptors(facts.descriptors)
            .setReply(Reply.valueOf("REPLY_" + facts.reply.name))
            .setLegacy(Legacy.valueOf("LEGACY_" + facts.legacy.name))
            .addAllLabels(facts.labels.map { Label.valueOf("LABEL_" + it.name) })
            .setBridge(Bridge.valueOf("BRIDGE_" + facts.bridge.name))
            .addAllComparisons(facts.comparisons.map { PathComparison.valueOf("COMPARISON_" + it.name) })
            .build().toByteArray().also { check(it.size <= 512) }
    }

    fun encodeInstrument(): ByteArray {
        val facts = checkNotNull(instrument.observation)
        val quality = if (facts.failed) emptyList() else channels.map {
            Quality.valueOf("QUALITY_" + facts.quality.getValue(it))
        }
        return InstrumentSample.newBuilder().setVersion(1).setFailed(facts.failed)
            .addAllQuality(quality).addAllMasks(facts.masks).setThreads(facts.threads).setGlib(facts.glib)
            .setRegions(facts.regions).setBytesTotal(facts.bytes.toInt()).setExternal(facts.external)
            .setTransport(Transport.valueOf("TRANSPORT_" + facts.transport.name))
            .build().toByteArray().also { check(it.size <= 512) }
    }

    fun compareCode(bytes: ByteArray, legacy: CollectorResult): RuntimeFacts.Integrity {
        check(legacy.collector == CollectorId.C7_CODE_INTEGRITY)
        val facts = RuntimeAdmission.integrity(bytes)
        verify(legacy, RuntimeStrategy.integrity(facts))
        return facts
    }

    fun compareBehavior(bytes: ByteArray, legacy: CollectorResult): RuntimeFacts.Behavior {
        check(legacy.collector == CollectorId.C8_BEHAVIOR)
        val facts = RuntimeAdmission.behavior(bytes)
        val result = RuntimeStrategy.behavior(facts)
        verify(legacy, result)
        if (facts.failed) return facts
        val abi = when (facts.abi) {
            RuntimeFacts.Abi.ARM64 -> "arm64-v8a"
            RuntimeFacts.Abi.ARM32 -> "armeabi-v7a"
            else -> "unknown"
        }
        val outcome = when (facts.reply) {
            RuntimeFacts.Reply.MATCH, RuntimeFacts.Reply.MATCH_WITH_ERROR -> "MATCH"
            RuntimeFacts.Reply.DIFFERENT, RuntimeFacts.Reply.ERROR -> "NO_MATCH"
            RuntimeFacts.Reply.UNSUPPORTED -> "UNSUPPORTED"
            RuntimeFacts.Reply.GATED -> "NOT_RUN"
            else -> "UNKNOWN"
        }
        check(legacy.meta["apd.abi"] == abi && legacy.meta["apd.outcome"] == outcome)
        val roots = result.matches.indices.filter { result.matches[it].rootEvidence }
        check(legacy.meta.keys.filter { it.startsWith("root.") }.toSet() == roots.map { "root.$it" }.toSet())
        for (index in roots) {
            val marker = legacy.meta.getValue("root.$index")
            check(marker.startsWith(result.matches[index].id + ":1:" + abi + ":"))
        }
        return facts
    }

    fun compareInstrument(bytes: ByteArray, legacy: CollectorResult): RuntimeFacts.Instrument {
        check(legacy.collector == CollectorId.C9_INSTRUMENTATION)
        val facts = RuntimeAdmission.instrument(bytes)
        val result = RuntimeStrategy.instrument(facts)
        verify(legacy, result)
        if (facts.failed) {
            check("error" in legacy.meta)
            return facts
        }
        for ((index, name) in channels.withIndex()) check(legacy.meta[name] == facts.quality[index].name)
        val ids = listOf("frida.maps", "frida.thread", "frida.rwx.anon_clusters", "frida.external_mapping",
            "frida.glib_threads", "frida.dbus")
        for ((index, name) in listOf("maps", "thread", "rwx", "external", "glib", "dbus").withIndex()) {
            check(legacy.meta[name + "Hits"] == result.matches.count { it.id == ids[index] }.toString())
        }
        if (facts.transport != RuntimeFacts.Transport.NONE) {
            val expected = if (facts.transport == RuntimeFacts.Transport.DIRECT)
                C9Analyzer.TRANSPORT_DBUS_AUTH else C9Analyzer.TRANSPORT_WEBSOCKET
            check(legacy.findings.last().raw["transport"] == expected)
        }
        return facts
    }

    private fun verify(legacy: CollectorResult, result: RuntimeStrategy.Result) {
        check(legacy.status.name == result.status.name && legacy.findings.size == result.matches.size)
        result.matches.forEachIndexed { index, match ->
            val old = legacy.findings[index]
            val id = when (match.id) {
                "integrity.prologue" -> match.id + "." + IntegrityAnalyzer.localSymbol(true, match.slot)
                "integrity.got_anon", "integrity.got_hooked" ->
                    match.id + "." + IntegrityAnalyzer.localSymbol(false, match.slot)
                "behavior.triple_diff" -> {
                    check(old.raw["path"] == BehaviorCollector.localComparisonPath(match.slot))
                    match.id
                }
                "frida.maps" -> local.localMappingRule(match.slot)
                "frida.thread" -> local.localThreadRule(match.slot)
                "frida.dbus" -> checkNotNull(instrument.observation).localEndpointRule()
                else -> match.id
            }
            val shared = if (match.sameMappingAs == 0) null else local.localMappingRule(match.sameMappingAs)
            check(old.collector == legacy.collector && old.ruleId == id && old.raw["sameMappingAs"] == shared &&
                old.confidence.name == match.grade && old.category.name == match.category &&
                old.framework == match.framework) { "Runtime finding differs at index $index" }
        }
    }
}
