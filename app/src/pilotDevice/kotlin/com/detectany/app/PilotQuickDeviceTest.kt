package com.detectany.app

import com.detectany.sdk.internal.Sample

import android.os.Build
import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.model.*
import com.detectany.core.nativeplatform.*
import com.detectany.data.signature.*
import com.detectany.selfguard.SelfGuardService
import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.collectors.props.PropertyCollector
import org.junit.Test

class PilotQuickDeviceTest {
    /** Separate diagnostic. Count logical JNI arguments/results, never VM copies or string contents. */
    private class Boundary : SyscallBackend {
        var calls = 0
        var bytes = 0
        fun record(key: String, resultBytes: Int) {
            calls++
            bytes += key.length * 2 + resultBytes
        }
        override fun statSvc(path: String) = JniSyscallBackend.statSvc(path).also { record(path, 9 * 8) }
        override fun statLibc(path: String) = JniSyscallBackend.statLibc(path).also { record(path, 9 * 8) }
        override fun existenceSvc(path: String) = JniSyscallBackend.existenceSvc(path).also { record(path, 4 + 2 * 8) }
    }

    @Test fun quickBoundaryCounts() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        val input = ScanInput(ScanTier.L1, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion,
            System.getProperty("os.version"), Build.SUPPORTED_ABIS.first())
        val plan = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY))
        val off = Boundary()
        val on = Boundary()
        val paths = PathProbeCollector(plan.entries.paths, TriplePathExecutor(off))
        val properties = PropertyCollector(signatureEntries = plan.entries.properties, directReader = { key ->
            PropJni.propGet(key).also { off.record(key, 2 * (it?.length ?: 0)) }
        })
        check(paths.collect(input).status != CollectorResult.Status.BLOCKED)
        check(properties.collect(input).status == CollectorResult.Status.OK)
        val replay = quickReplay(input, plan, on, TriplePathExecutor.FileJavaStatView(), { key ->
            Sample.read(key).also { on.record(key, 3 * 4 + 2 * (it.value?.length ?: 0)) }
        })
        check(replay.differences.isEmpty() && on.calls >= 8 + replay.propertyAttempts)
        inst.sendStatus(0, Bundle().apply {
            putString("quickBoundary", "off=${off.calls},${off.bytes} on=${on.calls},${on.bytes}")
        })
    }

    @Test fun sameRound() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        check(BuildConfig.DA_SIGNATURE_PUBKEY_B64.isEmpty() && BuildConfig.DA_SIGNATURE_UPDATE_URL.isEmpty())
        val local = if ("risk-apps.json" in requireNotNull(context.assets.list(""))) {
            context.assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
        } else LocalAppLists.EMPTY
        val db = BundledSignatureDb.db
        check(db.version == 26L)
        NativePlatform.ensureLoaded()
        val input = ScanInput(ScanTier.L1, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion,
            System.getProperty("os.version"), Build.SUPPORTED_ABIS.first())
        val result = quickReplay(input, checkNotNull(QuickPlan.bind(db, local)), JniSyscallBackend,
            TriplePathExecutor.FileJavaStatView(), { Sample.read(it) }, SelfGuardService.fromContext(context).inspect())
        inst.sendStatus(0, Bundle().apply {
            putString("pilotAggregate", "paths=${result.pathResolved}/4 props=${result.propertyResolved}/17 " +
                "reads=${result.propertyAttempts} errors=${result.differences} revisions=${result.revisions} " +
                "comparable=${result.compatible != null} us=${result.scanUs},${result.projectionUs},${result.evaluationUs}")
        })
        check(result.differences.isEmpty())
        check(result.propertyAttempts in 18..30)
        check(result.compatible == null || result.compatible == result.legacy)
    }
}
