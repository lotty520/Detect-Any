package com.detectany.app

import android.os.Bundle
import android.os.Process
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import java.io.File
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Explicit, isolated SLM review. The host checks both installed APK digests before collecting. */
class SystemlessMountReviewTest {
    @Test fun compare() {
        val args = InstrumentationRegistry.getArguments()
        val mode = when (args.getString("slmReview")) {
            "overlay" -> SlmMode.OVERLAY
            "file" -> SlmMode.FILE
            "both" -> SlmMode.BOTH
            else -> return assumeTrue(false)
        }
        val tier = when (args.getString("slmTier")) {
            "L2" -> ScanTier.L2
            "L3" -> ScanTier.L3
            else -> return assumeTrue(false)
        }
        val revision = selectedRevision(args.getString("slmRevision"), mode, tier) ?: return assumeTrue(false)
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        check(Process.myUid() == context.applicationInfo.uid && Process.myUid() != 0)
        lateinit var reader: () -> List<String>
        val scanner = ScanOrchestrator(context) { reader() }
        fun version() = ReviewVersion(tier, scanner.signatureSnapshot().version, BundledRuleSet.ruleSet.version)
        val review = SystemlessReview(mode, { File("/proc/self/mountinfo").readLines() },
            ::version, { args.getString("slmBuild").orEmpty() })
        val round = review.run { captured ->
            reader = captured
            scanner.scan(tier)
        }
        val v = version()
        val header = listOf("SLM$revision", tier, v.db, v.rules, round.reads, round.stable ?: "unchecked",
            round.baseline).joinToString(" ")
        val observations = round.evaluate(revision = revision)
        check(observations == round.evaluate(revision = revision))
        if (revision == 2) {
            val legacy = round.evaluate().associateBy { it.target }
            for (row in observations) {
                val old = legacy.getValue(row.target)
                check(old.original == row.original && old.referenced == row.referenced)
            }
        }
        for (observation in observations) {
            val payload = if (revision == 2) observation.receiptV2() else observation.receipt()
            inst.sendStatus(2, Bundle().apply { putString("slm", "$header $payload") })
        }
    }
}
