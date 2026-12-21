package com.detectany.core.engine

import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import java.util.Collections

/** FR-001: Derive scope from the scheduled plan independently of the returned results. */
class ScanCoverage private constructor(val planValid: Boolean, rows: List<Row>) {
    enum class State { COMPLETE, LIMITED, INCOMPLETE }
    enum class Status { OK, DEGRADED, BLOCKED, MISSING, INVALID }
    enum class Reason { NONE, PLATFORM_LIMIT, DEGRADED, TIMEOUT, BLOCKED, MISSING, INVALID }
    data class Row(val id: CollectorId, val status: Status, val reason: Reason)

    val collectors: List<Row> = Collections.unmodifiableList(rows)
    val state = when {
        !planValid || rows.any { it.status != Status.OK && it.status != Status.DEGRADED } -> State.INCOMPLETE
        rows.any { it.status == Status.DEGRADED } -> State.LIMITED
        else -> State.COMPLETE
    }

    companion object {
        internal fun summarize(
            expected: Set<CollectorId>,
            scheduled: List<CollectorId>,
            results: List<CollectorResult>,
            timeouts: Set<CollectorId> = emptySet(),
        ): ScanCoverage {
            val byId = scheduled.indices.groupBy { scheduled[it] }
            val valid = expected.isNotEmpty() && expected.containsAll(byId.keys) && results.size <= scheduled.size
            val rows = CollectorId.entries.filter { it in expected }.map { id ->
                val slots = byId[id].orEmpty()
                val result = slots.singleOrNull()?.let { results.getOrNull(it) }
                when {
                    slots.size > 1 -> Row(id, Status.INVALID, Reason.INVALID)
                    result == null -> Row(id, Status.MISSING, Reason.MISSING)
                    result.collector != id -> Row(id, Status.INVALID, Reason.INVALID)
                    else -> when (result.status) {
                        CollectorResult.Status.OK -> Row(id, Status.OK, Reason.NONE)
                        CollectorResult.Status.BLOCKED ->
                            Row(id, Status.BLOCKED, if (id in timeouts) Reason.TIMEOUT else Reason.BLOCKED)
                        CollectorResult.Status.DEGRADED -> {
                            val gated = id == CollectorId.C4_ENDPOINT && result.meta["unixGate"] == "BLOCKED"
                            Row(id, Status.DEGRADED, if (gated) Reason.PLATFORM_LIMIT else Reason.DEGRADED)
                        }
                    }
                }
            }
            return ScanCoverage(valid, rows)
        }
    }
}
