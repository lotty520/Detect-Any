package com.detectany.app

import com.detectany.sdk.internal.Sample
import com.detectany.sdk.AndroidFullReaders
import com.detectany.sdk.QuickCollectorSdk

import com.detectany.core.model.*
import com.detectany.core.nativeplatform.*
import com.detectany.data.signature.*
import org.junit.Assert.*
import org.junit.Test

class PilotQuickTest {
    @Test fun publicQuickInputsMatchTheFrozenScopeAndRejectReordering() {
        val db = BundledSignatureDb.db
        val approved = checkNotNull(QuickPlan.bind(db, LocalAppLists.EMPTY)).targets
        val paths = db.paths.takeLast(4).map { it.path }
        val properties = db.properties.filterNot { it.keyPrefix.startsWith("init.svc.") }
        val targets = properties.map { it.keyPrefix }
        val condition = properties.mapNotNull { it.valueContains }.single()
        assertEquals(approved.paths, paths)
        assertEquals(approved.properties, AndroidFullReaders.quickKeys(targets))
        QuickCollectorSdk.v26(paths, targets, condition).close()
        assertThrows(IllegalArgumentException::class.java) {
            QuickCollectorSdk.v26(paths.reversed(), targets, condition)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QuickCollectorSdk.v26(paths, targets.reversed(), condition)
        }
    }

    @Test fun declaredScopeAndSelfGuardRemainSeparate() {
        val entries = checkNotNull(QuickPlan.bind(BundledSignatureDb.db, LocalAppLists.EMPTY))
        val none = StatOutcome.Errno(2)
        val backend = object : SyscallBackend {
            override fun statSvc(path: String) = none
            override fun statLibc(path: String) = none
        }
        val guard = Finding("selfguard.repackaged_signature", CollectorId.C7_CODE_INTEGRITY,
            Confidence.A, Finding.Category.REPACKAGED, null, "fixture")
        for (tags in listOf("test-keys","release-keys")) {
            val result = quickReplay(ScanInput(ScanTier.L1,35,35,null,null),entries,backend,{ none },
                { Sample.of(if (it.endsWith(".tags")) tags else null) },listOf(guard))
            assertEquals(1,result.extras)
            assertEquals(if (tags == "test-keys") 4 else 0,result.legacy)
            assertEquals(result.legacy,result.compatible)
            assertEquals(result.compatible,result.candidate)
            assertEquals(emptySet<String>(),result.differences)
            assertEquals(setOf("c3-unknown"),result.revisions)
            assertEquals(28,result.propertyAttempts)
        }
    }

    @Test fun admissionAndUpdatesCannotChangeAnAcquiredSnapshot() {
        val store = QuickPlan.Store()
        val db = BundledSignatureDb.db
        val local = LocalAppLists.EMPTY
        store.publish(db, local)
        val pinned = store.acquire()
        val first = db.paths.first { it.confidence == "B" }
        fun grade(level: String) = db.copy(paths = db.paths.map { if (it == first) it.copy(confidence = level) else it })
        val weight = grade("A")
        val scope = grade("C")
        val condition = db.copy(properties = db.properties.map { it.copy(valueContains = "new") })
        val newPath = first.copy(id = "fixture", path = "/fixture")
        val changed = db.copy(paths = db.paths + newPath)
        assertEquals(pinned.targets, Targets.derive(local.collectorEntries(weight)))
        for (update in listOf(scope, condition, changed, db.copy(paths = db.paths.reversed()))) {
            assertNotEquals(pinned.targets, Targets.derive(local.collectorEntries(update)))
        }
        for (update in listOf(weight, scope, condition, changed, db.copy(version = 27))) {
            store.publish(update, local)
            assertThrows(IllegalStateException::class.java) { store.acquire() }
            assertEquals(26L, pinned.version)
            assertEquals(4, pinned.targets.paths.size)
        }
        store.publish(db, local.copy(appPaths = listOf(newPath)))
        assertThrows(IllegalStateException::class.java) { store.acquire() }
        store.publish(db, local)
        assertEquals(pinned.targets, store.acquire().targets)
    }
}
