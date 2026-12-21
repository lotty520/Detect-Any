package com.detectany.core.nativeplatform

/**
 * Expose libc and direct stat and access calls. TriplePathExecutor supplies the Java view.
 */
object SyscallJni {
    init { NativePlatform.ensureLoaded() }

    /** long[9] = [tag, errno, dev, ino, mode, uid, gid, size, mtimeSec] */
    external fun statSvc(path: String): LongArray

    /** Nine stat fields from libc. */
    external fun statLibc(path: String): LongArray

    /** long[2] = [tag, errno] */
    external fun accessSvc(path: String, mode: Int): LongArray

    /** Access result and errno from libc. */
    external fun accessLibc(path: String, mode: Int): LongArray

    /** Return tag, errno, filesystem type, block size and block count. */
    external fun statfsSvc(path: String): LongArray

    /** Reject calls outside the native allowlist even when invoked directly. */
    external fun svcNrAllowed(nr: Long): Boolean
}
