package com.detectany.app

import android.os.Build
import android.os.Bundle
import android.os.Process
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.virtualenv.VirtualEnvCollector
import com.detectany.core.engine.DetectionEngine
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.rules.BundledRuleSet
import com.detectany.core.rules.RulesEngine
import com.detectany.feature.report.ReportPresenter
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Run only C10 in a preconfigured profile. No shell identity or package enumeration. */
@RunWith(AndroidJUnit4::class)
class UserEnvironmentDeviceTest {
    @Test fun currentUser() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        assertEquals(context.applicationInfo.uid, Process.myUid())
        val engine = DetectionEngine(listOf(VirtualEnvCollector(context)), RulesEngine(BundledRuleSet.ruleSet))
        try {
            val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion, null, null)
            val report = ReportPresenter.present(engine.scan(input))
            val state = requireNotNull(report.userEnvironment)
            state.installsByType?.let { counts ->
                assertEquals(state.visibleInstalls, counts.values.sum())
            }
            val args = InstrumentationRegistry.getArguments()
            val observed = state.toMeta()
            for ((key, value) in observed) {
                args.getString(key)?.let { assertEquals(key, it, value) }
            }
            if (args.getString("userEnvironment") == "1") {
                val snapshot = JSONObject(observed).put("riskTypes", report.riskTypes.joinToString(",") { it.code })
                    .put("installsByType", report.userGroup?.evidence?.get("Installs by user type"))
                instrumentation.sendStatus(2, Bundle().apply { putString("userEnvironment", snapshot.toString()) })
            }
        } finally {
            engine.shutdown()
        }
    }
}
