package com.detectany.app

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.LocalAppLists
import java.io.File
import org.junit.Test

class PilotFullDeviceTest {
    @Test fun combinedL2DecisionAndAuthorizedViews() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        check(context.applicationInfo.targetSdkVersion == 35)
        val assets = context.assets
        val local = if ("risk-apps.json" in requireNotNull(assets.list(""))) {
            assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
        } else LocalAppLists.EMPTY
        val trial = FullTrial(local, Build.MODEL, Build.VERSION.SDK_INT <= 28)
        val scanner = ScanOrchestrator(context, trial::observe) { File("/proc/self/mountinfo").readLines() }
        val db = scanner.signatureSnapshot()
        val timings = ScanOrchestrator.ScanTimings()
        val report = scanner.scan(ScanTier.L2, timings)
        check(scanner.signatureSnapshot() === db)
        val metrics = trial.compare(db, report, checkNotNull(timings.inspection))
        InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
            putString("l2Frame", "bytes=${metrics.bytes} admissionUs=${metrics.admissionUs} scoringUs=${metrics.scoringUs}")
        })
    }
}
