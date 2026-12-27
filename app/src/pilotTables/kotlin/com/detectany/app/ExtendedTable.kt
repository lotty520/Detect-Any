package com.detectany.app

import com.detectany.data.signature.BundledSignatureDb
import com.detectany.fixtures.publicBehaviorTable
import com.detectany.fixtures.publicReaderTable
import com.detectany.sdk.MountMemoryTargets

/** Fixed public input shared by the offline app and the comparison harness. */
internal fun extendedTable(): MountMemoryTargets {
    val db = BundledSignatureDb.db
    require(db.version == 26L)
    val entries = BundledSignatureDb.toEntries(db)
    return publicReaderTable(checkNotNull(entries.mountPair).source,
        checkNotNull(entries.paths.single { it.id == "path.debug_ramdisk.magisk" }.framework),
        entries.filesystems.single().fsName, entries.deviceBaselines.associate { baseline ->
            require(baseline.stDev.keys.toList() == listOf("/dev", "/proc", "/sys"))
            baseline.model to baseline.stDev.values.toList()
        })
}

internal fun behaviorTable() = BundledSignatureDb.toSupercallSpecs(strict = true).let { specs ->
    require(BundledSignatureDb.db.version == 26L && specs.size == 3)
    val first = specs.single { it.family == "ksu_reboot" }
    val second = specs.single { it.family == "apatch_supercall" }
    val legacy = specs.single { it.family == "ksu_prctl" }
    publicBehaviorTable(requireNotNull(first.magic1), requireNotNull(first.magic2),
        requireNotNull(second.helloCmd), requireNotNull(second.helloMagic),
        requireNotNull(legacy.magic1), requireNotNull(second.superkey))
}
