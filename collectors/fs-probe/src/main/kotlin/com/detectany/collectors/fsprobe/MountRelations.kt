package com.detectany.collectors.fsprobe

import com.detectany.core.model.SignatureEntries.DeviceBaselineEntry
import java.util.Collections

/** Local relations only. Slots are one-based within the trusted snapshot. */
class MountRelations internal constructor(
    devices: List<Comparison>,
    partitions: Map<Int, Comparison>,
    val caState: CaState,
    caSlots: List<Int>,
) {
    enum class Comparison { SAME, DIFFERENT, UNAVAILABLE, UNSUPPORTED }
    enum class CaState { UNCONFIGURED, INCOMPLETE, COMPLETE }

    val devices: List<Comparison> = Collections.unmodifiableList(ArrayList(devices))
    val partitions: Map<Int, Comparison> = Collections.unmodifiableMap(LinkedHashMap(partitions))
    val caSlots: List<Int> = Collections.unmodifiableList(ArrayList(caSlots))
}

/** An incompatible observation drops only the comparison, never the collector result. */
internal class MountCapture(
    baseline: DeviceBaselineEntry?, profiles: List<String>, val layout: LayoutCapture? = null,
) {
    private val expected = baseline?.copy(stDev = LinkedHashMap(baseline.stDev))
    private val names = profiles.toList()
    private var compatible = true
    private var devices = emptyList<MountRelations.Comparison>()
    private val partitions = linkedMapOf<Int, MountRelations.Comparison>()
    private var caState = MountRelations.CaState.UNCONFIGURED
    private var caSlots = emptyList<Int>()

    init {
        require(expected == null || expected.stDev.size <= 4)
        require(names.size <= 6 && names.all { it.isNotBlank() } && names == names.distinct().sorted())
    }

    fun devices(actual: DeviceBaselineEntry?, samples: Map<String, Long>) {
        if (actual != expected || actual?.stDev?.keys?.toList() != expected?.stDev?.keys?.toList()) {
            compatible = false
            return
        }
        devices = expected?.stDev?.map { (path, value) -> compare(value, samples[path]) }.orEmpty()
    }

    fun partition(point: String, expected: Long?, actual: Long?) {
        val slot = FS_CROSS_SAMPLE_POINTS.indexOf(point) + 1
        if (slot == 0 || partitions.put(slot, compare(expected, actual)) != null) compatible = false
    }

    private fun compare(expected: Long?, actual: Long?) = when {
        expected == null -> MountRelations.Comparison.UNSUPPORTED
        actual == null -> MountRelations.Comparison.UNAVAILABLE
        expected == actual -> MountRelations.Comparison.SAME
        else -> MountRelations.Comparison.DIFFERENT
    }

    fun certificates(scan: SystemCaScan) {
        caState = if (scan.complete) MountRelations.CaState.COMPLETE else MountRelations.CaState.INCOMPLETE
        caSlots = scan.profiles.map { names.indexOf(it) + 1 }
        if (names.isEmpty() || 0 in caSlots) compatible = false
    }

    fun finish(): MountRelations? {
        if (!compatible || (names.isNotEmpty() && caState == MountRelations.CaState.UNCONFIGURED)) return null
        return MountRelations(devices, partitions, caState, caSlots)
    }
}
