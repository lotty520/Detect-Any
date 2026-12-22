package com.detectany.core.nativeplatform

/**
 * Injectable backend for the two native views.
 */
interface SyscallBackend {
    fun statLibc(path: String): StatOutcome
    fun statSvc(path: String): StatOutcome
    /** A backend without F_OK support cannot confirm an existence disagreement. */
    fun existenceSvc(path: String): PathState = PathState.INACCESSIBLE
}

/** Production JNI adapter. */
object JniSyscallBackend : SyscallBackend {
    override fun statLibc(path: String): StatOutcome = parseStatArray(SyscallJni.statLibc(path))
    override fun statSvc(path: String): StatOutcome = parseStatArray(SyscallJni.statSvc(path))
    override fun existenceSvc(path: String): PathState {
        val result = SyscallJni.accessSvc(path, 0) // F_OK
        require(result.size == 2)
        return if (result[0] == 0L) PathState.PRESENT else StatOutcome.Errno(result[1].toInt()).state
    }
}
