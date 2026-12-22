package com.detectany.core.nativeplatform

enum class PathState { PRESENT, ABSENT, INACCESSIBLE }

/**
 * Normalize stat results for cross-interface comparisons.
 */
sealed interface StatOutcome {
    data class Ok(
        val dev: Long,
        val ino: Long,
        val mode: Long,
        val uid: Long,
        val gid: Long,
        val size: Long,
        val mtimeSec: Long,
    ) : StatOutcome

    data class Errno(val code: Int) : StatOutcome {
        val permissionDenied: Boolean get() = code == 1 || code == 13 // EPERM, EACCES
    }

    /** A failed metadata lookup only establishes absence for ENOENT or ENOTDIR. */
    val state: PathState get() = when (this) {
        is Ok -> PathState.PRESENT
        is Errno -> if (code == 2 || code == 20) PathState.ABSENT else PathState.INACCESSIBLE
    }

    val exists: Boolean get() = this is Ok
}

/** Decode the nine fields from JNI. */
fun parseStatArray(arr: LongArray): StatOutcome {
    require(arr.size == 9) { "stat array must have 9 elements" }
    return if (arr[0] == 0L) {
        StatOutcome.Ok(
            dev = arr[2], ino = arr[3], mode = arr[4],
            uid = arr[5], gid = arr[6], size = arr[7], mtimeSec = arr[8],
        )
    } else {
        StatOutcome.Errno(arr[1].toInt())
    }
}
