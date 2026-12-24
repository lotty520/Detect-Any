package com.detectany.selfguard

import com.detectany.core.nativeplatform.NativePlatform

/** Native self-integrity bridge. */
object GuardJni {
    init { NativePlatform.ensureLoaded() }

    /** Restore the 32-byte signing digest and four-byte aggregate DEX CRC. */
    external fun decodeBaseline(encoded: ByteArray): ByteArray?

    /** Compare in constant time. */
    external fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean
}
