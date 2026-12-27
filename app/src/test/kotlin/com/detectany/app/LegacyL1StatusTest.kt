package com.detectany.app

import com.detectany.core.model.CollectorResult
import com.detectany.core.model.PathCoverage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** OP-FR-005 / ENG-FR-002. Checks the fixtures for M2, not a production message decoder. */
class LegacyL1StatusTest {
    private val rows = requireNotNull(javaClass.getResourceAsStream("/legacy-l1.status"))
        .bufferedReader().use { it.readLines() }.filterNot { it.startsWith('#') }.map { it.split(' ') }

    private fun validate(row: List<String>) {
        require(row.size == 12)
        val (name, status, progress) = row
        val (planned, attempted, resolved, counts, payload) = row.drop(3)
        val (required, optional, eligible, capability) = row.drop(8)
        val derived = status in setOf("MISSING", "INVALID", "UNKNOWN_TYPE", "NOT_REQUESTED", "UNPLANNED")
        val outside = status in setOf("NOT_REQUESTED", "UNPLANNED")
        when (capability) {
            "file.target" -> require(!outside && planned.toInt() == legacySlots("C1.target").size)
            "property.boot" -> require(!outside && planned == "1")
            "-" -> require(outside && planned == "-")
            else -> error("Unknown fixture capability")
        }
        if (derived) {
            require(listOf(progress, attempted, resolved, counts, payload).all { it == "-" })
        } else if (progress == "UNKNOWN") {
            require(attempted == "?" && resolved == "?" && counts == "-" && status == "TIMEOUT")
        } else {
            val n = planned.toInt()
            val tried = attempted.toInt()
            val known = resolved.toInt()
            require(tried in 0..n && known in 0..tried)
            when (progress) {
                "FINISHED" -> require(tried == n)
                "NOT_STARTED" -> require(tried == 0)
                "IN_PROGRESS_AT_STOP" -> require(status in setOf("TIMEOUT", "FAILED"))
                else -> error("Unknown fixture progress")
            }
            if (status == "OK") require(known == n && payload != "INITIAL")
            if (status == "PARTIAL") require(known < n && (known > 0 || payload == "INITIAL"))
            if (status == "FAILED" && progress == "FINISHED") require(known == 0)
            if (status == "NOT_CONFIGURED" || status == "UNSUPPORTED") require(progress == "NOT_STARTED")
            if (capability == "file.target" && progress == "FINISHED") require(counts != "-")
            if (counts != "-") {
                require(capability == "file.target")
                val values = counts.split('/').map(String::toInt)
                require(values.size == 4 && progress == "FINISHED")
                val paths = PathCoverage(values[0], values[1], values[2], values[3])
                require(paths.probed == tried && paths.resolved == known)
                val expected = when (paths.status) {
                    CollectorResult.Status.OK -> "OK"
                    CollectorResult.Status.DEGRADED -> "PARTIAL"
                    CollectorResult.Status.BLOCKED -> if (paths.failed == 0) "PERMISSION_DENIED" else "FAILED"
                }
                require(expected == status)
            }
        }
        val coverage = when (status) {
            "OK" -> "COMPLETE"
            "PARTIAL" -> "LIMITED"
            "UNSUPPORTED" -> if (name == "approved-platform-limit") "LIMITED" else "INCOMPLETE"
            "NOT_REQUESTED" -> "EXCLUDED"
            else -> "INCOMPLETE"
        }
        require(required == coverage)
        require(optional == when {
            outside -> coverage
            status == "OK" -> "OK"
            else -> "GAP"
        })
        require((payload != "-") == (status == "OK" || status == "PARTIAL"))
        require(eligible == when (payload) {
            "-" -> "NONE"
            "NEGATIVE" -> "ZERO"
            "STRONG", "INITIAL" -> "EVIDENCE"
            else -> error("Unknown fixture payload")
        })
    }

    @Test fun requiredAndOptionalFixturesAreComplete() {
        assertEquals(rows.size, rows.map { it.first() }.distinct().size)
        assertEquals(setOf("OK", "PARTIAL", "FAILED", "PERMISSION_DENIED", "TIMEOUT", "UNSUPPORTED",
            "NOT_CONFIGURED", "INVALID", "MISSING", "UNKNOWN_TYPE", "NOT_REQUESTED", "UNPLANNED"),
            rows.map { it[1] }.toSet())
        rows.forEach(::validate)
    }

    @Test fun contradictoryFixturesFailBeforeReplay() {
        fun reject(name: String, column: Int, value: String) {
            val broken = rows.single { it.first() == name }.toMutableList()
            broken[column] = value
            assertThrows(IllegalArgumentException::class.java) { validate(broken) }
        }
        reject("clean", 7, "-")
        reject("denied", 7, "STRONG")
        reject("failed", 6, "0/0/4/5")
        reject("denied", 6, "-")
        reject("mixed", 5, "4")
        reject("deadline-unknown", 4, "0")
        reject("missing", 10, "ZERO")
        reject("c3-truncated", 5, "1")
        reject("unavailable", 8, "LIMITED")
        reject("unplanned", 9, "GAP")
    }
}
