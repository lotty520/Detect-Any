package com.detectany.app

import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.compat.platform.*
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallBackend
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.evaluation.AndroidFullEvaluation
import com.detectany.protocol.AndroidFullV1
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.endpointtrial.UnixRelation
import com.detectany.protocol.platformtrial.FullPaths
import com.detectany.protocol.v1.*
import com.detectany.sdk.AndroidFullReaders
import com.detectany.sdk.FullCollectorSdk
import com.detectany.session.MemorySession
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test

class PilotFullSdkTest {
    private val local = LocalAppLists.EMPTY.collectorEntries(BundledSignatureDb.db)
    private val paths = local.paths.map { it.path }
    private val sockets = local.sockets.map { it.name }
    private val properties = local.properties.map { AndroidFullReaders.Predicate(it.keyPrefix, it.valueContains) }

    @Test fun approvedTableLocksOrderingAndConditions() {
        AndroidFullReaders.v26(47, paths, sockets, properties).close()
        val changed = properties.toMutableList()
        changed[1] = AndroidFullReaders.Predicate(properties[1].prefix, null)
        assertThrows(IllegalArgumentException::class.java) { AndroidFullReaders.v26(47, paths, sockets, changed) }
        assertThrows(IllegalArgumentException::class.java) { AndroidFullReaders.v26(47, paths.reversed(), sockets, properties) }
        assertThrows(IllegalArgumentException::class.java) { AndroidFullReaders.v26(47, paths, sockets.reversed(), properties) }
        assertThrows(IllegalArgumentException::class.java) {
            AndroidFullReaders.v26(47, paths, sockets, properties, mapOf(Slot.PATHS to FullCollectorSdk.Reader { error("unexpected") }))
        }
    }

    @Test fun pathEncodingMatchesLegacyAcrossAccessFileTypesAndViewDifferences() {
        val regular = StatOutcome.Ok(7, 42, 0x8000, 1000, 1000, 123, 1700000000)
        val views = listOf(StatOutcome.Errno(5), StatOutcome.Errno(13), StatOutcome.Errno(2),
            regular.copy(mode = 0x4000), regular.copy(mode = 0x8040), regular)
        val input = ScanInput(ScanTier.L2, 35, 35, "6.1.75", "arm64-v8a")
        val target = local.paths.take(1)
        for (svc in views) for (libc in views) for (java in views) {
            val backend = object : SyscallBackend {
                override fun statSvc(path: String) = svc
                override fun statLibc(path: String) = libc
                override fun existenceSvc(path: String) = svc.state
            }
            val executor = TriplePathExecutor(backend) { java }
            val observed = PathProbeCollector(target, executor).observeFull(target)
            observed.collect(input)
            assertEquals(observed.observation!!.single(), AndroidFullReaders.pathCode(executor.probe(paths.first())))
        }
    }

    @Test fun endpointGateAndFirstRelation() {
        for (api in 24..36) {
            val status = ProbeCap.status(Probe.PROC_NET_UNIX, PlatformEnv(api, 35, null))
            assertEquals(status.capability == ProbeCapability.ALLOWED, AndroidFullReaders.allowTable(api))
        }
        val lines = sequenceOf("header", "a b c d e f g @x", "a b c d e f g x",
            "a b c d e f g /folder/y", "a b c d e f g z")
        assertEquals(listOf(UnixRelation.ABSTRACT, UnixRelation.SUFFIX, UnixRelation.EXACT, UnixRelation.NONE),
            AndroidFullReaders.relations(lines, listOf("x", "y", "z", "missing")))
        assertThrows(java.io.IOException::class.java) {
            AndroidFullReaders.relations(sequenceOf("header", "a".repeat(4097)), listOf("x"))
        }
    }

    @Test fun partialSdkRequestIsEvaluatedByTheIndependentSession() {
        val snapshot = FullTrial(LocalAppLists.EMPTY, "fixture", false).profile
        val owner = MemorySession.Principal("fixture", "offline")
        val id = ByteString.copyFrom(ByteArray(16))
        val open = SessionRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
            .setPlatform(AndroidFullV1.PLATFORM).setScenarioId(AndroidFullV1.SCENARIO).build()
        val reader = FullCollectorSdk.Reader {
            FullCollectorSdk.Snapshot(FullPaths.newBuilder().setVersion(1)
                .setStates(ByteString.copyFrom(ByteArray(paths.size) { 2 })).build().toByteArray())
        }
        MemorySession(owner, { 1L }, MemorySession.Proof.NOT_NEEDED,
            listOf(AndroidFullEvaluation.profile(snapshot))).use { session ->
            val frame = session.open(owner, open.toByteArray())
            FullCollectorSdk(snapshot.configuration, mapOf(Slot.PATHS to reader)).use { sdk ->
                val result = sdk.collect(id, frame.grant, frame.toByteArray(), 1)
                val bytes = checkNotNull(result.request).toByteArray()
                val response = session.submit(owner, id, bytes)
                assertEquals(EvaluationStatus.EVALUATION_PARTIAL, response.status)
                assertEquals(frame.grant.itemsCount - 1, response.coverage.requiredIncomplete)
                assertEquals(listOf(Reason.UNCONFIGURED), response.coverage.reasonsList)
                assertTrue(response.hasRisk())
                assertFalse(response.risk.hasRating())
                assertEquals(response, session.submit(owner, id, bytes))
            }
        }
    }
}
