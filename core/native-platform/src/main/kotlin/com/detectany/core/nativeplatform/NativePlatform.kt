package com.detectany.core.nativeplatform

import java.util.concurrent.atomic.AtomicBoolean

/**
 * Load the shared library once and expose its JNI adapters.
 */
object NativePlatform {
    private val loaded = AtomicBoolean(false)

    fun ensureLoaded() {
        if (loaded.compareAndSet(false, true)) {
            System.loadLibrary("detectany_native")
        }
    }

    /** Version used to verify the bridge. */
    external fun nativeVersion(): String
}
