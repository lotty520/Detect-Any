package com.detectany.core.nativeplatform

/**
 * Injectable backend for the two native views.
 */
interface SyscallBackend {
    fun statLibc(path: String): StatOutcome
    fun statSvc(path: String): StatOutcome
}

/** Production JNI adapter. */
object JniSyscallBackend : SyscallBackend {
    override fun statLibc(path: String): StatOutcome = parseStatArray(SyscallJni.statLibc(path))
    override fun statSvc(path: String): StatOutcome = parseStatArray(SyscallJni.statSvc(path))
}
