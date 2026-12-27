package com.detectany.app

import com.detectany.collectors.fsprobe.MountCollector
import com.detectany.core.model.*
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.engine.MountAdmission
import com.detectany.engine.MountFacts
import com.detectany.engine.MountRoundFacts
import org.junit.Assert.*
import org.junit.Test

/** Synthetic, shared by desktop and Android. These rows do not measure device coverage. */
class PilotMountFixtureTest {
    private val input = ScanInput(ScanTier.L2, 35, 35, null, null)
    private val db = BundledSignatureDb.db
    private val targets = BundledSignatureDb.toEntries(db).filesystems
    private val row = "101 1 8:1 / /private-fixture ro - ext4 private-source ro"

    @Test fun sameReadMatchesBothLegacyRulesAndProtectsInputs() {
        val minimum = 3
        for (rows in listOf(listOf(row), List(3) { row }, List(4) { row }, listOf(row, "invalid"), emptyList())) {
            for (registered in listOf(true, false, null)) {
                var reads = 0
                var lookups = 0
                val collector = MountCollector(
                    mountInfoReader = { reads++; rows },
                    filesystemsReader = {
                        lookups++
                        when (registered) {
                            true -> List(2) { "nodev\t" + targets.single().fsName }
                            false -> listOf("nodev\t" + targets.single().fsName + "2")
                            null -> throw SecurityException("private-error")
                        }
                    },
                    fsEntries = targets, deviceModel = { "private-model" }, stDevPaths = emptyList(),
                    baselineLookup = { SignatureEntries.DeviceBaselineEntry(it, minimum) },
                    mountChecks = SignatureEntries.MountChecks(),
                )
                val round = MountTrial.observe(collector)
                val legacy = round.collect(input)
                val bytes = MountTrial.encode(round, db)
                MountTrial.compare(bytes, minimum, legacy)
                val facts = MountAdmission.validate(bytes)
                assertEquals(rows.size.takeIf { rows.isNotEmpty() && "invalid" !in rows }, facts.count)
                assertEquals(when {
                    rows.isEmpty() -> MountFacts.Registration.SKIPPED
                    registered == null -> MountFacts.Registration.UNAVAILABLE
                    registered -> MountFacts.Registration.PRESENT
                    else -> MountFacts.Registration.ABSENT
                }, facts.registration)
                assertEquals(1, reads)
                assertEquals(if (rows.isEmpty()) 0 else 1, lookups)
                assertTrue(bytes.size <= 10)
                for (secret in listOf("private", targets.single().fsName, "mount.too_clean")) {
                    assertFalse(bytes.decodeToString().contains(secret))
                }
            }
        }
    }

    @Test fun requireBoundSnapshotAndCompletedObservation() {
        val round = MountTrial.observe(MountCollector(mountInfoReader = { throw SecurityException() },
            fsEntries = targets, filesystemsReader = { error("unexpected read") }))
        assertThrows(IllegalStateException::class.java) { MountTrial.encode(round, db) }
        val legacy = round.collect(input)
        val bytes = MountTrial.encode(round, db)
        assertEquals(MountFacts.View.UNAVAILABLE, MountAdmission.validate(bytes).view)
        MountTrial.compare(bytes, null, legacy)
        for (other in listOf(db.copy(version = 27L), db.copy(filesystems = emptyList()),
            db.copy(deviceBaselines = emptyList()), db.copy(mountChecks = null))) {
            assertThrows(IllegalArgumentException::class.java) { MountTrial.encode(round, other) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            MountTrial.observe(MountCollector(fsEntries = targets + targets))
        }
    }

    @Test fun mixedRelationsStayOrderedAndPrivate() {
        val base = BundledSignatureDb.toEntries(db).deviceBaselines.first()
        val paths = base.stDev.keys.toList()
        val trial = MountTrial.Extended(base.model)
        val rows = listOf("2 1 8:2 / /vendor ro - ext4 private-source ro",
            "1 0 8:1 / / ro - ext4 private-source ro", "3 1 8:3 / /data ro - ext4 private-source ro")
        val source = MountCollector(mountInfoReader = { rows }, filesystemsReader = { listOf(targets.single().fsName) },
            fsEntries = targets, deviceModel = { base.model }, baselineLookup = { base },
            statSampler = { when (it) {
                paths[0] -> base.stDev.getValue(it)
                paths[1] -> 987654321L
                else -> null
            } },
            statfsSampler = { if (it == "/") longArrayOf(0, 0, 0xEF53, 0, 0) else longArrayOf(0, 0, 1, 0, 0) },
            caMatcher = { null }, caStore = { throw SecurityException("private-store") })
        val legacy = trial.observe(source).collect(input)
        val bytes = trial.encode(db)
        val facts = trial.compare(bytes, legacy)
        assertEquals(listOf(MountRoundFacts.Relation.SAME, MountRoundFacts.Relation.DIFFERENT,
            MountRoundFacts.Relation.READ_UNAVAILABLE), facts.devices)
        assertEquals(listOf(4, 1, 2), facts.partitions.keys.toList())
        assertEquals(MountRoundFacts.Certificates.CA_INCOMPLETE, facts.certificates)
        assertEquals(5, legacy.findings.size)
        assertTrue(bytes.size <= 96)
        val text = bytes.decodeToString()
        for (secret in paths + listOf(base.model, "private", "987654321", "/vendor", "ext4", targets.single().fsName)) {
            assertFalse(text.contains(secret))
        }
        val first = db.deviceBaselines.first()
        val reversed = first.copy(stDev = first.stDev.entries.reversed().associate { it.toPair() })
        assertThrows(IllegalArgumentException::class.java) {
            trial.encode(db.copy(deviceBaselines = listOf(reversed) + db.deviceBaselines.drop(1)))
        }
        assertThrows(IllegalArgumentException::class.java) { trial.encode(db.copy(systemCas = db.systemCas.reversed())) }
        assertThrows(IllegalStateException::class.java) { trial.observe(source) }
    }
}
