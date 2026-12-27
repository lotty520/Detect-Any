package com.detectany.app

import com.detectany.collectors.endpoints.EndpointCollector
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.PathState
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.engine.EndpointStrategy
import org.junit.Assert.*
import org.junit.Test

class PilotEndpointFixtureTest {
    private val db = BundledSignatureDb.db
    private val entries = BundledSignatureDb.toEntries(db).sockets
    private val files = entries.filter { it.name.startsWith("/") }
    private val input = ScanInput(ScanTier.L2, 28, 35, null, null)

    private fun mixed(privatePath: String): ByteArray {
        val table = listOf("header") + listOf(files.first().name, "@${entries[1].name}",
            "$privatePath/${entries.first().name}", entries.first().name, "@unrelated", files.first().name)
            .map { "0 0 0 0 0 0 0 $it" }
        val trial = EndpointTrial(true)
        val round = trial.observe(EndpointCollector(unixReader = { table }, entries = entries,
            fileState = { if (it == files.first().name) PathState.PRESENT else PathState.INACCESSIBLE }))
        val legacy = round.collect(input)
        val bytes = trial.encode(db)
        val result = trial.compare(bytes, legacy)
        val timed = legacy.copy(meta = legacy.meta + ("elapsedMs" to "12"))
        trial.compare(bytes, timed)
        assertThrows(IllegalStateException::class.java) {
            trial.compare(bytes, timed.copy(meta = timed.meta + ("fsProbed" to "0")))
        }
        assertThrows(IllegalStateException::class.java) {
            trial.compare(bytes, timed.copy(meta = timed.meta + ("elapsedMs" to "-1")))
        }
        assertEquals(1, result.inaccessibleFiles)
        assertEquals(EndpointStrategy.Reason.NONE, result.reason)
        assertEquals(listOf(entries[0].id, entries[1].id, files.first().id, files.first().id),
            result.matches.map { it.target.id })
        assertEquals(listOf("TABLE", "TABLE", "TABLE", "FILE"), result.matches.map { it.source.name })
        assertThrows(IllegalStateException::class.java) {
            trial.compare(bytes, legacy.copy(findings = legacy.findings.reversed()))
        }
        assertThrows(IllegalArgumentException::class.java) { trial.encode(db.copy(version = 27L)) }
        assertThrows(IllegalArgumentException::class.java) { trial.encode(db.copy(sockets = db.sockets.reversed())) }
        return bytes
    }

    @Test fun privatePrefixAndRawRowsStayLocal() {
        assertArrayEquals(mixed("/private/first"), mixed("/private/other"))
    }

    @Test fun preserveCoverageAndIndependentFiles() {
        for (api in listOf(28, 29, 35)) {
            val trial = EndpointTrial(api == 28)
            var reads = 0
            val round = trial.observe(EndpointCollector(unixReader = { reads++; throw SecurityException() },
                entries = entries, fileState = { if (it == files.last().name) PathState.PRESENT else PathState.ABSENT }))
            val legacy = round.collect(input.copy(apiLevel = api))
            val result = trial.compare(trial.encode(db), legacy)
            assertEquals(if (api == 28) 1 else 0, reads)
            assertEquals(if (api == 28) EndpointStrategy.Reason.DEGRADED else EndpointStrategy.Reason.PLATFORM_LIMIT,
                result.reason)
            assertEquals(files.last().id, result.matches.single().target.id)
            assertEquals(0, result.inaccessibleFiles)
        }
    }

    @Test fun rejectReorderedSourceAndKeepEmptyTableDistinct() {
        val trial = EndpointTrial(true)
        assertThrows(IllegalArgumentException::class.java) {
            trial.observe(EndpointCollector(entries = entries.reversed()))
        }
        val round = trial.observe(EndpointCollector(unixReader = { emptyList() }, entries = entries,
            fileState = { throw SecurityException() }))
        val legacy = round.collect(input)
        val result = trial.compare(trial.encode(db), legacy)
        assertTrue(result.matches.isEmpty())
        assertEquals(files.size, result.inaccessibleFiles)
        assertEquals(EndpointStrategy.Reason.NONE, result.reason)
    }
}
