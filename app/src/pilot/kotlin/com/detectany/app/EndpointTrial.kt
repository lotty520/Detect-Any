package com.detectany.app

import com.detectany.collectors.endpoints.EndpointCollector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.SignatureDb
import com.detectany.engine.EndpointAdmission
import com.detectany.engine.EndpointFacts
import com.detectany.engine.EndpointStrategy
import com.detectany.protocol.endpointtrial.EndpointSample
import com.detectany.protocol.endpointtrial.FileState
import com.detectany.protocol.endpointtrial.UnixRelation
import com.detectany.protocol.endpointtrial.UnixTable

/** Test-only bridge. The trusted profile and gate come from outside the protobuf message. */
internal class EndpointTrial(tableAllowed: Boolean) {
    private val approved = BundledSignatureDb.db
    private val entries = BundledSignatureDb.toEntries(approved).sockets
    val profile = EndpointFacts.Profile(entries.map {
        EndpointFacts.Target(it.id, it.confidence.name, it.category.name, it.framework, it.name.startsWith("/"))
    }, tableAllowed)
    private lateinit var round: EndpointCollector.Observed

    fun observe(source: EndpointCollector): EndpointCollector.Observed {
        check(!::round.isInitialized)
        return source.observeOnce(entries).also { round = it }
    }

    fun encode(db: SignatureDb): ByteArray {
        require(db.version == 26L && db.version == approved.version && db.sockets == approved.sockets)
        val facts = checkNotNull(round.observation)
        return EndpointSample.newBuilder().setVersion(1).setProfile(db.version.toInt())
            .setTable(UnixTable.valueOf(facts.table.name))
            .addAllRelations(facts.relations.map { UnixRelation.valueOf(it.name) })
            .addAllFiles(facts.files.map { FileState.valueOf(it.name) })
            .build().toByteArray().also { check(it.size <= 144) }
    }

    fun compare(bytes: ByteArray, legacy: CollectorResult): EndpointStrategy.Result {
        check(legacy.collector == CollectorId.C4_ENDPOINT)
        val facts = EndpointAdmission.validate(bytes, profile)
        val result = EndpointStrategy.evaluate(facts)
        val gate = if (profile.tableAllowed) "ALLOWED" else "BLOCKED"
        // DetectionEngine appends its own timing after collect() returns.
        legacy.meta["elapsedMs"]?.let { check(it.toLong() >= 0) }
        check(legacy.meta - "elapsedMs" == mapOf("unixGate" to gate, "fsProbed" to facts.files.size.toString()))
        val ok = result.reason == EndpointStrategy.Reason.NONE
        check(legacy.status == if (ok) CollectorResult.Status.OK else CollectorResult.Status.DEGRADED)
        check(result.matches.size == legacy.findings.size)
        result.matches.forEachIndexed { index, match ->
            val old = legacy.findings[index]
            val target = match.target
            val sourceKey = if (match.source == EndpointStrategy.Source.TABLE) "hit" else "name"
            check(old.collector == legacy.collector && old.raw.keys == setOf(sourceKey) &&
                old.ruleId == target.id && old.confidence.name == target.grade &&
                old.category.name == target.category && old.framework == target.framework) {
                "C4 finding differs at index $index"
            }
        }
        return result
    }
}
