package com.detectany.core.nativeplatform

object ObservedProperty {
    init { NativePlatform.ensureLoaded() }
    external fun read(key: String, metadata: IntArray): String?
}
