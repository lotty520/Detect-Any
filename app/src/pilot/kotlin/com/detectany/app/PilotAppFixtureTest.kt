package com.detectany.app

import com.detectany.collectors.appfp.AppFingerprintCollector
import com.detectany.collectors.appfp.AppFingerprintCollector.PackageHit
import com.detectany.core.model.*
import com.detectany.core.model.SignatureEntries.AppEntry
import com.detectany.engine.AppFacts
import com.detectany.core.nativeplatform.views.AppViews
import com.detectany.sdk.LocalAppTargets
import com.detectany.sdk.internal.AppReader
import org.junit.Assert.*
import org.junit.Test

class PilotAppFixtureTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)

    private fun mixed(prefix: String, pin: String): ByteArray {
        val marker = "$prefix.marker"
        val entries = (0..7).map { i ->
            AppEntry("app.$prefix.$i", listOf("$prefix.app$i"),
                if (i in 1..3) listOf(pin) else emptyList(),
                if (i in 1..6) listOf(marker) else emptyList(),
                prefix, if (i == 6) Confidence.C else Confidence.A, Finding.Category.HOOK)
        }
        var reads = 0
        val query: (String) -> PackageHit? = { name ->
            val index = name.substringAfterLast(".app").toInt()
            when (index) {
                0 -> null
                1 -> PackageHit(true, pin.uppercase(), null)
                2 -> PackageHit(true, "00".repeat(32), null)
                else -> PackageHit(true, null, "/$prefix/$index")
            }
        }
        val content: (String, List<String>) -> Set<String> = { path, _ ->
            reads++
            if (path.endsWith("/5")) emptySet() else setOf(marker)
        }
        val source = AppFingerprintCollector(query, content, entries)
        val trial = AppTrial(entries)
        assertThrows(IllegalArgumentException::class.java) {
            trial.observe(AppFingerprintCollector(entries = entries.reversed()))
        }
        val legacy = trial.observe(source).collect(input)
        val bytes = trial.encode(entries)
        val result = trial.compare(bytes, legacy)
        assertEquals(3, reads)
        val table = LocalAppTargets(1, entries.map {
            LocalAppTargets.Target(it.packageNames, it.certPins, it.dexStrings)
        })
        val independent = AppReader(table, { name, _ ->
            query(name)?.let { AppViews.Visible(it.certSha256Hex, it.baseApkPath) }
        }, { path, markers, _ -> content(path, markers) })
        assertArrayEquals(bytes, independent.read().data)
        assertEquals(6, reads)
        assertEquals(listOf(1, 4, 5, 6, 7).map { entries[it].id }, result.listEvidence.map { it.id })
        assertEquals(listOf("B", "B", "C", "C", "C"), result.listEvidence.map { it.grade.name })
        assertThrows(IllegalArgumentException::class.java) { trial.encode(entries.reversed()) }
        assertThrows(IllegalStateException::class.java) {
            trial.compare(bytes, legacy.copy(findings = legacy.findings.reversed()))
        }
        return bytes
    }

    @Test fun onlyRelationsCrossTheBoundary() {
        assertArrayEquals(mixed("first", "ab".repeat(32)), mixed("second", "cd".repeat(32)))
    }

    @Test fun privateErrorsAndPartialResultsStayLocal() {
        val entries = listOf("one", "two").map {
            AppEntry("app.$it", listOf(it), framework = "fixture", confidence = Confidence.B,
                category = Finding.Category.HOOK)
        }
        fun failed(message: String): ByteArray {
            val trial = AppTrial(entries)
            val legacy = trial.observe(AppFingerprintCollector(packageQuery = {
                if (it == "two") throw SecurityException(message)
                PackageHit(true, null, null)
            }, entries = entries)).collect(input)
            val bytes = trial.encode(entries)
            val result = trial.compare(bytes, legacy)
            assertEquals(AppFacts.State.FAILED, result.state)
            assertTrue(result.listEvidence.isEmpty())
            return bytes
        }
        assertArrayEquals(failed("first"), failed("second"))
    }

    @Test fun noListMeansNoQueries() {
        val trial = AppTrial(emptyList())
        var reads = 0
        val legacy = trial.observe(AppFingerprintCollector(packageQuery = { reads++; null })).collect(input)
        val result = trial.compare(trial.encode(emptyList()), legacy)
        assertEquals(0, reads)
        assertEquals(AppFacts.State.UNCONFIGURED, result.state)
        assertTrue(result.listEvidence.isEmpty())
    }
}
