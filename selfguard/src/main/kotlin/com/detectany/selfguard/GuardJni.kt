package com.detectany.selfguard

import com.detectany.core.nativeplatform.GuardJni as PlatformGuard

/** Compatibility entry points for existing application callers. */
object GuardJni {
    fun decodeBaseline(encoded: ByteArray): ByteArray? = PlatformGuard.decodeBaseline(encoded)
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = PlatformGuard.constantTimeEquals(a, b)
}
