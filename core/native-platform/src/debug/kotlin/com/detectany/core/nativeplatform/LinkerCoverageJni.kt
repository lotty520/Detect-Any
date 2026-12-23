package com.detectany.core.nativeplatform

/** Fixed labels and aggregate counts only. Null means either snapshot was incomplete. */
object LinkerCoverageJni {
    init {
        NativePlatform.ensureLoaded()
    }

    external fun sample(): String?
}
