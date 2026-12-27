package com.detectany.sdk.internal

import com.detectany.core.nativeplatform.ObservedProperty
import com.detectany.protocol.v1.*

internal class Sample(val value: String?, val state: Reading, val completeness: Completeness) {
    val intact get() = completeness == Completeness.FULL
    companion object {
        fun read(key: String): Sample {
            val meta = IntArray(3)
            val v = ObservedProperty.read(key, meta) ?: return of(null)
            val completeness = when {
                meta[2] and 5 != 0 -> Completeness.TRUNCATED
                meta[2] != 0 || meta[0] != meta[1] -> Completeness.UNKNOWN_COMPLETENESS
                else -> Completeness.FULL
            }
            return of(v, completeness)
        }
        fun of(v: String?, quality: Completeness = Completeness.FULL) = when {
            v == null -> Sample(null, Reading.NO_VALUE, Completeness.INAPPLICABLE)
            v.isEmpty() -> Sample(v, Reading.EMPTY, quality)
            else -> Sample(v, Reading.PRESENT, quality)
        }
    }
}
