package com.detectany.core.nativeplatform

/**
 * Load the shared library once and expose its JNI adapters.
 */
object NativePlatform {
    private var loaded = false

    @Synchronized
    fun ensureLoaded() {
        if (!loaded) {
            System.loadLibrary("detectany_native")
            loaded = true
        }
    }

    /** Version used to verify the bridge. */
    external fun nativeVersion(): String
}
