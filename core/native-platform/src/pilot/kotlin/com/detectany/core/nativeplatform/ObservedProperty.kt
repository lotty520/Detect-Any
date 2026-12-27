package com.detectany.core.nativeplatform

/** Pilot-only native read. Byte counts and flags never leave this process. */
object ObservedProperty {
    init { NativePlatform.ensureLoaded() }
    external fun read(key: String, metadata: IntArray): String?
    external fun fixture(length: Int): IntArray?
    external fun encodePaths(fields: IntArray, limit: Int): ByteArray?
}
