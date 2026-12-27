package com.detectany.app

import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.appfp.AppFingerprintCollector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanTier
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.engine.AppFacts
import java.io.File
import org.junit.Test

class PilotAppDeviceTest {
    @Test fun effectiveLocalProfileAndL2Round() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val assets = context.assets
        val configured = "risk-apps.json" in requireNotNull(assets.list(""))
        val local = if (configured) {
            assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
        } else LocalAppLists.EMPTY
        val trial = AppTrial(local.collectorEntries(BundledSignatureDb.db).apps)
        val scanner = ScanOrchestrator(context, { source ->
            if (source is AppFingerprintCollector) trial.observe(source) else source
        }) { File("/proc/self/mountinfo").readLines() }
        val db = scanner.signatureSnapshot()
        val targets = local.collectorEntries(db).apps
        val report = scanner.scan(ScanTier.L2)
        check(scanner.signatureSnapshot() === db && report.coverage.planValid)
        val legacy = report.collectorResults.single { it.collector == CollectorId.C5_APP_FINGERPRINT }
        val result = trial.compare(trial.encode(targets), legacy)
        check(result.state == if (targets.isEmpty()) AppFacts.State.UNCONFIGURED else AppFacts.State.COMPLETE)
        check(report.coverage.collectors.single { it.id == legacy.collector }.reason.name == "NONE")
    }
}
