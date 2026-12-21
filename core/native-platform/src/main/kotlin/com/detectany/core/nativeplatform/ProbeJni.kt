package com.detectany.core.nativeplatform

/**
 * JNI bridge for structural and behavioral observations.
 */
object ProbeJni {
    init { NativePlatform.ensureLoaded() }

    /** Use the loaded library ABI rather than the preferred device ABI. */
    external fun compiledAbi(): String

    /**
     * Each maps row yields start, end, permission offset, path offset and length. A permission
     * offset of -1 selects the full line. Unsupported or oversized input returns null.
     */
    external fun parseMaps(input: ByteArray): LongArray?

    /** Resolve links in the current descriptor table. */
    external fun fdNames(): Array<String>

    /**
     * Element zero is ret and errno. Remaining elements name new descriptors.
     */
    external fun ksuProbe(magic1: Long, magic2: Long, magic3: Long, arg4: Long): Array<String>

    /** Return value, errno and elapsed nanoseconds in that order. */
    external fun apatchProbe(key: String, verAndCmd: Long): LongArray

    /** Return the write result and errno. A negative result can indicate open failure. */
    external fun selinuxLabelProbe(label: String): LongArray

    /** Read native bridge error state. */
    external fun nativebridgeError(): Int

    /** Legacy request result and error status. */
    external fun prctlProbe(option: Long, a2: Long, a3: Long, a4: Long, a5: Long): LongArray

    /**
     * Return median truncate, ftruncate and getpid timings in nanoseconds. Timing alone cannot
     * establish attribution.
     */
    external fun supercallTiming(iterations: Int): LongArray

    /** Return the parent trace event message or -1 when unavailable. */
    external fun ptraceParentEventmsg(): Long

    /** Read ordinary process memory. Execute-only regions may appear zero-filled. */
    external fun memRead(addr: Long, len: Int): ByteArray?

    /** Read execute-only code and restore the original permissions. */
    external fun textRead(addr: Long, len: Int): ByteArray?

    /** Return tab-separated library names and mapped addresses. */
    external fun solist(): Array<String>

    /** Controlled mapping visibility. One means visible, zero means missing and -1 means unknown. */
    external fun rwxSelfProbe(): Int

    /** Read a small process file or return null when unavailable. */
    external fun readSelfFile(path: String, maxLen: Int): ByteArray?

    /** Read thread names or return null when unavailable. */
    external fun threadComms(): Array<String>?
}
