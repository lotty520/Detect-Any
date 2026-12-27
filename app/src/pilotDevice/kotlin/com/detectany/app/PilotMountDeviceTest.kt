package com.detectany.app

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.ScanTier
import com.detectany.engine.MountAdmission
import com.detectany.engine.MountFacts
import com.detectany.engine.MountRoundFacts
import java.io.File
import org.junit.Test

class PilotMountDeviceTest {
    @Test fun sameL2RoundUsesTheEffectiveSnapshot() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        lateinit var round: MountCollector.Observed
        val trial = MountTrial.Extended(Build.MODEL)
        val scanner = ScanOrchestrator(context, { source ->
            if (source is MountCollector) trial.observeLayout(source).also { round = it } else source
        }) { File("/proc/self/mountinfo").readLines() }
        val db = scanner.signatureSnapshot()
        val report = scanner.scan(ScanTier.L2)
        check(scanner.signatureSnapshot() === db && report.coverage.planValid)
        check(report.coverage.collectors.single { it.id == CollectorId.C2_MOUNT }.reason.name != "TIMEOUT")
        val legacy = report.collectorResults.single { it.collector == CollectorId.C2_MOUNT }
        val bytes = MountTrial.encode(round, db)
        val facts = MountAdmission.validate(bytes)
        check(facts.view == MountFacts.View.COMPLETE) { facts.view.name }
        check(facts.count?.toString() == legacy.meta["mounts"])
        // Both certification devices restrict this source. A negative observation is different.
        if (Build.VERSION.SDK_INT >= 29) {
            check(facts.registration == MountFacts.Registration.UNAVAILABLE) { facts.registration.name }
        } else {
            check(facts.registration == MountFacts.Registration.ABSENT ||
                facts.registration == MountFacts.Registration.PRESENT) { facts.registration.name }
        }
        val minimum = db.deviceBaselines.singleOrNull { it.model == Build.MODEL }?.mountCountMin
        MountTrial.compare(bytes, minimum, legacy)
        val extended = trial.compare(trial.encode(db), legacy)
        check(extended.sample.count == facts.count && extended.sample.registration == facts.registration)
        check(extended.partitions.isNotEmpty())
        check(extended.certificates == MountRoundFacts.Certificates.CA_COMPLETE)
        check(legacy.meta["systemCa"] == "complete")
        trial.compareLayout(trial.encodeLayout(db), legacy)
    }
}
