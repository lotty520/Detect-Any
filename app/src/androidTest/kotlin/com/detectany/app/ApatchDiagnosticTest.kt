package com.detectany.app

import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import org.junit.Assert.*
import org.junit.Test

/** APD-FR-003: Export only the selected diagnostic fields from the test APK. */
internal fun apatchDiagnostic(requested: Boolean, run: String, results: List<CollectorResult>): String? {
    if (!requested) return null
    require(run.matches(Regex("[A-Za-z0-9_-]{1,48}")))
    val prefix = "APATCH-DIAG v=1 run=$run"
    val unknown = "$prefix abi=unknown outcome=UNKNOWN reason=NO_RESULT errno=- END=$run"
    val c8 = results.singleOrNull { it.collector == CollectorId.C8_BEHAVIOR } ?: return unknown
    if (c8.status != CollectorResult.Status.OK) return unknown
    val meta = c8.meta
    val outcome = meta["apd.outcome"]
    val reason = meta["apd.reason"]
    val abi = meta["apd.abi"]
    val valid = when (outcome) {
        "MATCH" -> abi == "arm64-v8a" && reason == "NONE"
        "NO_MATCH" -> abi == "arm64-v8a" && reason in setOf("NATIVE_ERROR", "OTHER_RETURN")
        "UNSUPPORTED" -> abi == "armeabi-v7a" && reason == "ABI"
        "NOT_RUN" -> abi == "arm64-v8a" && reason in setOf("CONFIG", "GATED")
        else -> false
    }
    if (!valid) return unknown
    val observed = c8.findings.filter { it.ruleId == "behavior.apatch_supercall" }
    if (outcome == "MATCH") {
        if (observed.singleOrNull()?.confidence != Confidence.B) return unknown
    } else if (observed.isNotEmpty()) return unknown
    val errno = if (reason == "NATIVE_ERROR") {
        meta["apatchErrno"]?.toIntOrNull()?.takeIf { it in 1..4095 }?.toString() ?: return unknown
    } else "-"
    return "$prefix abi=$abi outcome=$outcome reason=$reason errno=$errno END=$run"
}

class ApatchDiagnosticTest {
    @Test fun outputIsOptionalAndAllowlisted() {
        val id = CollectorId.C8_BEHAVIOR
        val c8 = CollectorResult(id, CollectorResult.Status.OK, meta = mapOf(
            "apd.abi" to "arm64-v8a", "apd.outcome" to "NO_MATCH", "apd.reason" to "NATIVE_ERROR",
            "apatchErrno" to "2", "apatchRet" to "private-marker", "apatchNs" to "private-marker",
        ))
        fun render(result: CollectorResult) = apatchDiagnostic(true, "fixture", listOf(result))!!
        assertNull(apatchDiagnostic(false, "fixture", listOf(c8)))
        assertEquals("APATCH-DIAG v=1 run=fixture abi=arm64-v8a outcome=NO_MATCH reason=NATIVE_ERROR errno=2 END=fixture", render(c8))
        for (key in listOf("apd.abi", "apd.outcome", "apd.reason", "apatchErrno")) {
            val line = render(c8.copy(meta = c8.meta + (key to "private-marker")))
            assertTrue(line.contains("outcome=UNKNOWN"))
            assertFalse(line.contains("private-marker"))
        }
        val match = c8.copy(meta = c8.meta + mapOf("apd.outcome" to "MATCH", "apd.reason" to "NONE"))
        assertTrue(render(match).contains("outcome=UNKNOWN"))
        val hit = Finding("behavior.apatch_supercall", id, Confidence.B, Finding.Category.ROOT_KERNEL,
            "apatch", "private-marker")
        assertTrue(render(match.copy(findings = listOf(hit))).contains("outcome=MATCH "))
        assertTrue(render(c8.copy(findings = listOf(hit))).contains("outcome=UNKNOWN"))
        assertTrue(render(c8.copy(status = CollectorResult.Status.BLOCKED)).contains("outcome=UNKNOWN"))
    }
}
