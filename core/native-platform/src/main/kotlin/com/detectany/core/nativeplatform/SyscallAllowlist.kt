package com.detectany.core.nativeplatform

/**
 * Mirror the native allowlist for each ABI.
 */
object SyscallAllowlist {

    /** arm64 uses the generic Linux numbering. */
    val ARM64 = setOf(56L, 57L, 79L, 48L, 43L, 142L, 167L, 117L, 45L)

    /**
     * 32-bit ARM uses the EABI compatibility table.
     */
    val ARM32 = setOf(322L, 6L, 327L, 334L, 266L, 88L, 172L, 26L)

    /**
     * Keep historical numbering mistakes out of the allowlist.
     */
    val ARM32_FORBIDDEN = setOf(300L, 46L)

    /** Never allow statx on either architecture. */
    const val STATX_ARM64 = 291L
    const val STATX_ARM32 = 397L

    fun forArch(abi: String?): Set<Long>? = when (abi) {
        "arm64-v8a" -> ARM64
        "armeabi-v7a" -> ARM32
        else -> null
    }
}
