package com.detectany.app

import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.core.nativeplatform.views.AppViews
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.engine.AppAdmission
import com.detectany.engine.AppFacts
import com.detectany.engine.AppStrategy
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.CollectionDecoder
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.LocalAppTargets
import com.detectany.sdk.internal.AppReader
import org.junit.Assert.*
import org.junit.Test

/** White-box only. Compare approved evidence locally, without emitting application identities. */
class LocalAppCoverageTest {
    @Test fun localApplicationEvidence() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val args = InstrumentationRegistry.getArguments()
        require(!args.containsKey("expectedAppEvidence")) { "Manual C5 expectations are disabled" }
        val mode = args.getString("c5Mode", "empty")
        require(mode == "empty" || mode == "positive")
        val positive = mode == "positive"
        val baseline = if (positive) {
            val token = requireNotNull(args.getString("c5Token")) { "Missing C5 token" }
            require(token.matches(Regex("[0-9a-f]{32}")))
            val source = context.cacheDir.resolve("c5-$token")
            check(source.isFile) { "Missing C5 baseline" }
            try { source.readText() } finally { check(source.delete()) }
        } else null
        val table = if (positive) {
            context.assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
        } else LocalAppLists.EMPTY
        var queries = 0
        var contents = 0

        fun checkList(table: LocalAppLists, config: Int): Set<String> {
            val entries = table.collectorEntries(BundledSignatureDb.db).apps
            val targets = LocalAppTargets(config, entries.map {
                LocalAppTargets.Target(it.packageNames, it.certPins, it.dexStrings)
            })
            val reader = AppReader(targets, { name, signing ->
                queries++
                AppViews.query(context.packageManager, name, signing)
            }, { path, markers, budget ->
                contents++
                AppViews.scan(path, markers, budget)
            })
            FullCollectorSdk(config, mapOf(Slot.APPS to reader)).use { sdk ->
                val result = sdk.collectLocal()
                assertEquals(FullCollectorSdk.Status.OK, result.status)
                val data = CollectionDecoder.decode(checkNotNull(result.envelope).toByteArray(), config)
                assertEquals(setOf(Slot.APPS.item.itemId), data.samples.keys)
                val sample = data.samples.getValue(Slot.APPS.item.itemId)
                val facts = AppAdmission.validate(sample.toByteArray(), AppTrial(entries).profile)
                assertEquals(if (entries.isEmpty()) AppFacts.State.UNCONFIGURED else AppFacts.State.COMPLETE, facts.state)
                return AppStrategy.evaluate(facts).listEvidence.map { "${it.id}:${it.grade}" }.toSet()
            }
        }

        val observed = checkList(table, if (positive) 2 else 1)
        val status = if (positive) {
            C5Baseline.verify(baseline, table.apps.isNotEmpty(), observed)
            "matched=3 expected=3"
        } else {
            check(observed.isEmpty() && queries == 0 && contents == 0)
            "empty queries=0 content=0"
        }
        instrumentation.sendStatus(2, Bundle().apply { putString("localCoverage", status) })
    }
}
