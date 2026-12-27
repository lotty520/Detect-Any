package com.detectany.app

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorId.*
import com.detectany.core.model.ScanTier
import com.detectany.selfguard.SelfGuardService
import org.junit.Assert.*
import org.junit.Test

/** OP-FR-001 / OP-NFR-001. Reviewed Android inventory, never a runtime discovery mechanism. */
class LegacyL1InventoryTest {
    private data class Entry(
        val id: CollectorId?,
        val implementation: Class<*>,
        val batch: String,
        val sources: Map<String, String>,
    )

    private val inventory = listOf(
        Entry(C1_PATH, com.detectany.collectors.fsprobe.PathProbeCollector::class.java, "M3",
            mapOf("file.target" to "direct/libc/java/confirmation")),
        Entry(C2_MOUNT, com.detectany.collectors.fsprobe.MountCollector::class.java, "later-1",
            mapOf("mount.view" to "mount-snapshot", "filesystem" to "filesystem-view", "system_ca" to "trust-store")),
        Entry(C3_PROPERTY, com.detectany.collectors.props.PropertyCollector::class.java, "M4",
            mapOf("property.target" to "initial", "property.pair" to "initial/fallback",
                "property.boot" to "initial/recheck", "property.area" to "storage")),
        Entry(C4_ENDPOINT, com.detectany.collectors.endpoints.EndpointCollector::class.java, "later-1",
            mapOf("endpoint.table" to "socket-table", "socket.target" to "local-socket")),
        Entry(C5_APP_FINGERPRINT, com.detectany.collectors.appfp.AppFingerprintCollector::class.java, "later-1",
            mapOf("app.target" to "package-visibility", "app.content" to "installed-content")),
        Entry(C6_MEMORY_MAP, com.detectany.collectors.memmap.MemoryMapCollector::class.java, "later-2",
            mapOf("memory.mapping" to "mapping", "loader" to "loader", "visibility" to "mapping/loader",
                "memory.source" to "installation")),
        Entry(C7_CODE_INTEGRITY, com.detectany.collectors.codeintegrity.CodeIntegrityCollector::class.java, "later-2",
            mapOf("code.entry" to "own-library", "relocation" to "own-library")),
        Entry(C8_BEHAVIOR, com.detectany.collectors.behavior.BehaviorCollector::class.java, "later-2",
            mapOf("behavior.channel" to "guarded-operation", "access" to "platform", "comparison" to "paired-reads")),
        Entry(C9_INSTRUMENTATION, com.detectany.collectors.instrumentprobe.InstrumentProbeCollector::class.java, "later-2",
            mapOf("instrumentation.endpoint" to "local-session", "instrumentation.mapping" to "mapping",
                "thread" to "current-process")),
        Entry(C10_VIRTUAL_ENV, com.detectany.collectors.virtualenv.VirtualEnvCollector::class.java, "later-3",
            mapOf("virtual.hardware" to "device", "sensor" to "sensor-service", "graphics" to "renderer",
                "container" to "runtime", "user" to "user-context")),
        Entry(C11_BEHAVIORAL, com.detectany.collectors.behaviorcheck.BehaviorCheckCollector::class.java, "later-3",
            mapOf("network" to "connectivity", "accessibility" to "service", "automation" to "service",
                "sim" to "telephony", "battery" to "power", "geo" to "regional-settings")),
        Entry(C12_SCREEN_SHARE, com.detectany.collectors.screenshare.ScreenShareCollector::class.java, "later-3",
            mapOf("recording" to "capture", "display" to "display-service", "input" to "input-service",
                "touch" to "foreground-window", "endpoint" to "local-session", "debug" to "settings",
                "apps" to "package-visibility")),
        Entry(C13_ATTESTATION, com.detectany.feature.attestation.AttestationCollector::class.java, "later-4",
            mapOf("proof.material" to "device", "verification" to "verifier")),
        Entry(null, SelfGuardService::class.java, "later-4",
            mapOf("self.signature" to "app", "self.dex" to "app", "self.trace" to "current-process")),
    )

    // D4 row fields only. Block status and counts have a separate contract.
    private val common = setOf("observation_id", "target_id")
    private val reading = common + setOf("source", "state", "sample_phase", "completeness")
    private val fields = mapOf(
        (C1_PATH to "file.target") to common + setOf("direct", "libc", "java", "kind", "executable",
            "native_delta", "java_delta", "existence_confirmation"),
        (C3_PROPERTY to "property.target") to reading + setOf("match", "predicate_id", "predicate_result", "relation_refs"),
        (C3_PROPERTY to "property.pair") to reading + setOf("relation", "relation_refs", "fallback_reason"),
        (C3_PROPERTY to "property.boot") to reading + setOf("boot_state"),
    )

    @Test fun productEntryPointsAreAccountedFor() {
        val ids = inventory.mapNotNull { it.id }
        assertEquals(ScanOrchestrator.expectedCollectors(ScanTier.L3), ids.toSet())
        assertEquals(ids.size, ids.distinct().size)
        assertEquals(SelfGuardService::class.java, inventory.single { it.id == null }.implementation)
        for (entry in inventory) {
            assertEquals(entry.id != null, Collector::class.java.isAssignableFrom(entry.implementation))
            assertTrue(entry.batch.isNotBlank() && entry.sources.isNotEmpty())
            assertTrue(entry.sources.all { it.key.isNotBlank() && it.value.isNotBlank() })
        }
    }

    @Test fun onlyReviewedQuickCapabilitiesCanProjectFields() {
        assertEquals(ScanOrchestrator.expectedCollectors(ScanTier.L1), fields.keys.map { it.first }.toSet())
        assertEquals(setOf("file.target", "property.target", "property.pair", "property.boot"),
            fields.keys.map { it.second }.toSet())
        for ((key, allowed) in fields) {
            assertTrue(key.second in inventory.single { it.id == key.first }.sources)
            assertTrue(allowed.containsAll(common))
        }
        val forbidden = setOf("raw", "key", "path", "value", "errno", "detail", "hash", "score", "unknown")
        for (entry in inventory) {
            for (capability in entry.sources.keys + "unknown") {
                val allowed = fields[entry.id to capability].orEmpty()
                assertTrue(allowed.intersect(forbidden).isEmpty())
                if (entry.batch.startsWith("later") || capability in setOf("property.area", "unknown")) {
                    assertTrue(allowed.isEmpty())
                }
            }
        }
    }
}
