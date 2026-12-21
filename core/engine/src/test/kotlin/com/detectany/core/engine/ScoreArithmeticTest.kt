package com.detectany.core.engine

import com.detectany.core.model.CollectorId.C8_BEHAVIOR
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.core.model.Finding.Category.ANTI_DETECT_PRESENT
import com.detectany.core.model.Finding.Category.ROOT_KERNEL
import kotlin.test.Test
import kotlin.test.assertEquals

/** SC-FR-001: Derive expected values independently from the production scorer. */
class ScoreArithmeticTest {
    private fun checkWeight(
        grade: Confidence,
        count: Int,
        weight: Int,
        score: Int,
        conclusive: Boolean,
        anti: Boolean = false,
    ) {
        val category = if (anti) ANTI_DETECT_PRESENT else ROOT_KERNEL
        val ids = List(count) { "fixture.$it" }
        val findings = ids.map { Finding(it, C8_BEHAVIOR, grade, category, null, "") }
        val verdict = ScoreModel().score(findings, emptyList())
        val case = "L2/no-rules $category $grade x$count"
        assertEquals(if (count == 0) emptyMap() else mapOf(category.name to weight), verdict.frameworkScores, case)
        assertEquals(score, verdict.riskScore, case)
        assertEquals(conclusive, verdict.conclusive, case)
        assertEquals(anti, verdict.antiDetectPresent, case)
        assertEquals(if (count == 0) emptySet() else setOf(category), verdict.categories, case)
        assertEquals(ids, verdict.evidenceVector, case)
        println("$case base=$weight bonus=0 total=$weight score=$score conclusive=$conclusive")
    }

    @Test fun noRulesAndDefaultThreshold() {
        checkWeight(Confidence.C, 0, 0, 0, false)
        checkWeight(Confidence.C, 1, 5, 4, false)
        checkWeight(Confidence.B, 1, 15, 6, false) // Truncate the square root before doubling.
        checkWeight(Confidence.A, 1, 40, 50, true)
        checkWeight(Confidence.C, 125, 625, 49, false) // Raw score 50.
        checkWeight(Confidence.A, 64, 2560, 100, true) // Raw score 100.
        checkWeight(Confidence.A, 100, 4000, 100, true) // Raw score 126.
    }

    @Test fun antiDetectTruncatesPerObservation() {
        checkWeight(Confidence.A, 1, 60, 50, true, anti = true)
        checkWeight(Confidence.B, 1, 22, 8, false, anti = true)
        checkWeight(Confidence.C, 2, 14, 6, false, anti = true) // Truncate each contribution before combining them.
    }
}
