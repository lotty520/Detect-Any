package com.detectany.collectors.fsprobe

/** Facts from one initial mount view and one optional registration lookup. No device identifiers. */
class MountObservation internal constructor(
    val snapshot: Snapshot,
    val count: Int?,
    val registration: Registration,
) {
    enum class Snapshot { UNAVAILABLE, EMPTY, PARTIAL, COMPLETE, OVER_LIMIT }
    enum class Registration { SKIPPED, UNCONFIGURED, UNAVAILABLE, EMPTY, PRESENT, ABSENT }

    internal companion object {
        fun from(rows: Int?, parsed: Int, registration: Registration): MountObservation {
            val snapshot = when {
                rows == null -> Snapshot.UNAVAILABLE
                rows == 0 -> Snapshot.EMPTY
                rows != parsed -> Snapshot.PARTIAL
                parsed > 65535 -> Snapshot.OVER_LIMIT
                else -> Snapshot.COMPLETE
            }
            return MountObservation(snapshot, parsed.takeIf { snapshot == Snapshot.COMPLETE }, registration)
        }
    }
}
