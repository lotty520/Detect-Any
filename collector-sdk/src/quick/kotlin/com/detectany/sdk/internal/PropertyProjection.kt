package com.detectany.sdk.internal

import com.detectany.sdk.internal.QuickProjection.Companion.TARGET
import com.detectany.sdk.internal.QuickProjection.Companion.PAIR
import com.detectany.sdk.internal.QuickProjection.Companion.BOOT
import com.detectany.protocol.FactProjection
import com.detectany.protocol.v1.*

/** The only value comparisons approved for v26. No source strings or hashes cross this boundary. */
internal fun QuickProjection.properties(
    first: List<Sample>, extra: Map<Int, Sample>, second: Sample, bridgeCondition: String,
): List<ObservationBlock> {
    val targetItem = items.single { it.capabilityId == TARGET }.itemId
    val pairItem = items.single { it.capabilityId == PAIR }.itemId
    fun ref(itemId: Int, id: Int) = ObservationRef.newBuilder().setScanId(scanId)
        .setItemId(itemId).setObservationId(id).build()
    fun row(id: Int, target: Int, phase: Phase) = PropertyRow.newBuilder().setObservationId(id)
        .setTargetId(target).setSamplePhase(phase).setSource(Source.DERIVED).setState(Reading.PRESENT)
    fun direct(id: Int, target: Int, phase: Phase, sample: Sample) = row(id, target, phase)
        .setSource(Source.DIRECT).setState(sample.state).setCompleteness(sample.completeness)
    fun block(cap: Int, total: Int, valid: Int, rows: List<PropertyRow>, usable: Boolean = valid > 0): ObservationBlock {
        val b = header(cap).setCoverage(ItemCoverage.newBuilder().setProgress(Progress.FINISHED)
            .setPlanned(total).setAttempted(total).setResolved(valid))
        if (!usable) return b.setStatus(ExecutionStatus.FAILED).setReason(Reason.NO_USABLE_READINGS).build()
        b.setPayload(FactProjection.properties(rows))
        return if (valid == total) b.setStatus(ExecutionStatus.OK).setReason(Reason.NONE).build()
        else b.setStatus(ExecutionStatus.PARTIAL).setReason(Reason.RESTRICTED).build()
    }
    val keys = ArrayList<PropertyRow>(18)
    var validKeys = 0
    for (target in 2..17) {
        val sample = first[target-1]
        if (sample.intact) validKeys++
        val r = direct(target, target, Phase.INITIAL, sample)
        if (target <= 5) r.setMatch(if (sample.value != null) KeyMatch.EXACT else KeyMatch.MATCH_UNKNOWN)
        keys.add(r.build())
        if (sample.intact && (target == 2 || target == 10)) {
            val predicate = if (target == 2) 1 else 2
            val condition = if (target == 2) bridgeCondition else "test-keys"
            val hit = requireNotNull(sample.value).contains(condition)
            keys.add(row(100 + predicate, target, Phase.PREDICATE).setPredicateId(predicate)
                .addRelationRefs(ref(targetItem, target))
                .setPredicateResult(if (hit) PredicateResult.SATISFIED else PredicateResult.UNSATISFIED).build())
        }
    }
    val pairs = ArrayList<PropertyRow>(6 + extra.size)
    fun pairValue(r: PropertyRow.Builder, target: Int): String? {
        val fallback = extra[target]
        if (fallback != null) {
            pairs.add(direct(100 + target, target, Phase.PAIR_FALLBACK, fallback)
                .setFallbackReason(FallbackReason.MISSING_INITIAL).build())
            r.addRelationRefs(ref(pairItem, 100 + target))
        } else r.addRelationRefs(ref(targetItem, target))
        return (fallback ?: first[target-1]).takeIf { it.intact }?.value
    }
    var validPairs = 0
    for (i in 1..6) {
        val r = row(i, i, Phase.PAIR_RELATION)
        val left = pairValue(r, 4 + 2*i)
        val right = pairValue(r, 5 + 2*i)
        if (left.isNullOrEmpty() || right.isNullOrEmpty()) {
            r.setState(Reading.NO_VALUE).setRelation(Relation.INCOMPARABLE)
        } else {
            validPairs++
            r.setRelation(if (left == right) Relation.SAME else Relation.DIFFERENT)
        }
        pairs.add(r.build())
    }
    val boot = listOf(first.first(), second).mapIndexed { i, sample ->
        direct(i + 1, 1, if (i == 0) Phase.INITIAL else Phase.DIRECT_RECHECK, sample)
            .setBootState(when {
                !sample.intact -> BootState.BOOT_UNKNOWN
                sample.value == "green" -> BootState.GREEN
                else -> BootState.OTHER_BOOT
            }).build()
    }
    return listOf(
        block(TARGET, 16, validKeys, keys),
        block(PAIR, 6, if (validKeys == 0) 0 else validPairs, pairs),
        block(BOOT, 1, if (first.first().intact && second.intact) 1 else 0, boot,
            first.first().intact || second.intact),
    )
}
