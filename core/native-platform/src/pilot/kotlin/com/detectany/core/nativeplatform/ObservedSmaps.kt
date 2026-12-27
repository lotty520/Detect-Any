package com.detectany.core.nativeplatform

/** Current process only. Non-null input is a bounded fixture. Negative means unavailable. */
object ObservedSmaps {
    init { NativePlatform.ensureLoaded() }
    external fun count(starts: LongArray, fixture: ByteArray?): Int
}
