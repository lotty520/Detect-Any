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
        val expected = args.getString("expectedAppEvidence").orEmpty().split(',').filter(String::isNotBlank).toSet()
        val local = if ("risk-apps.json" in requireNotNull(context.assets.list("")))
            context.assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
        else LocalAppLists.EMPTY

        fun checkList(table: LocalAppLists, config: Int): Set<String> {
            val entries = table.collectorEntries(BundledSignatureDb.db).apps
            val targets = LocalAppTargets(config, entries.map {
                LocalAppTargets.Target(it.packageNames, it.certPins, it.dexStrings)
            })
            val reader = AppReader(targets, { name, signing ->
                check(entries.isNotEmpty())
                AppViews.query(context.packageManager, name, signing)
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

        assertTrue(checkList(LocalAppLists.EMPTY, 1).isEmpty())
        val observed = checkList(local, 2)
        val hits = expected.intersect(observed).size
        instrumentation.sendStatus(0, Bundle().apply {
            putString("localCoverage", "matched=$hits expected=${expected.size} emptyTableChecked=true")
        })
        assertEquals(expected.size, hits)
    }
}
