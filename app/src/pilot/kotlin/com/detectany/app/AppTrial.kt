package com.detectany.app

import com.detectany.collectors.appfp.AppFingerprintCollector
import com.detectany.core.engine.isAppListEvidence
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.SignatureEntries.AppEntry
import com.detectany.engine.AppAdmission
import com.detectany.engine.AppFacts
import com.detectany.engine.AppStrategy
import com.detectany.engine.AppStrategy.EvidenceKind
import com.detectany.protocol.apptrial.AppRelation
import com.detectany.protocol.apptrial.AppSample
import com.detectany.protocol.apptrial.AppState

/** One trusted local list and one L2 round. Never forward the relation vector to a transport. */
internal class AppTrial(entries: List<AppEntry>) {
    private val approved = entries.map {
        it.copy(packageNames = it.packageNames.toList(), certPins = it.certPins.toList(), dexStrings = it.dexStrings.toList())
    }
    val profile = AppFacts.Profile(approved.map {
        val mode = when {
            it.certPins.isNotEmpty() -> AppFacts.Mode.PIN
            it.dexStrings.isNotEmpty() -> AppFacts.Mode.CONTENT
            else -> AppFacts.Mode.NAME
        }
        AppFacts.Target(it.id, it.category.name, it.framework, AppFacts.Grade.valueOf(it.confidence.name), mode)
    })
    private lateinit var round: AppFingerprintCollector.Observed

    fun observe(source: AppFingerprintCollector): AppFingerprintCollector.Observed {
        check(!::round.isInitialized)
        return source.observeOnce(approved).also { round = it }
    }

    fun encode(current: List<AppEntry>): ByteArray {
        require(current == approved)
        val facts = checkNotNull(round.observation)
        return AppSample.newBuilder().setVersion(1).setState(AppState.valueOf(facts.state.name))
            .addAllRelations(facts.relations.map { AppRelation.valueOf(it.name) })
            .build().toByteArray().also { check(it.size <= 144) }
    }

    fun compare(bytes: ByteArray, legacy: CollectorResult): AppStrategy.Result {
        check(legacy.collector == CollectorId.C5_APP_FINGERPRINT)
        val result = AppStrategy.evaluate(AppAdmission.validate(bytes, profile))
        val failed = result.state == AppFacts.State.FAILED
        check(legacy.status == if (failed) CollectorResult.Status.BLOCKED else CollectorResult.Status.OK)
        legacy.meta["elapsedMs"]?.let { check(it.toLong() >= 0) }
        val meta = legacy.meta - "elapsedMs"
        if (failed) {
            check(meta.keys == setOf("error"))
        } else {
            val count = if (approved.isEmpty()) "not configured" else approved.size.toString()
            check(meta == mapOf("appFingerprints" to count))
        }
        check(result.listEvidence.size == legacy.findings.size)
        result.listEvidence.forEachIndexed { index, match ->
            val old = legacy.findings[index]
            val kind = when {
                old.raw["pinned"] == "true" -> EvidenceKind.CERTIFICATE
                "probes" in old.raw -> EvidenceKind.CONTENT
                old.raw["contentVerified"] == "false" -> EvidenceKind.UNCONFIRMED_CONTENT
                old.raw.keys == setOf("package") -> EvidenceKind.NAME_ONLY
                else -> error("Unexpected C5 evidence")
            }
            check(old.collector == legacy.collector && old.isAppListEvidence && kind == match.evidence &&
                old.ruleId == match.id && old.category.name == match.category &&
                old.confidence.name == match.grade.name && old.framework == match.framework) {
                "C5 finding differs at index $index"
            }
        }
        return result
    }
}
