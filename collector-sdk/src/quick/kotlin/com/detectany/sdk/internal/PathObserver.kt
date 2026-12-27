package com.detectany.sdk.internal

import com.detectany.core.nativeplatform.*
import com.detectany.protocol.v1.*

internal class PathObserver(
    private val targets: List<String>,
    private val backend: SyscallBackend,
    private val view: TriplePathExecutor.JavaStatView,
) : SyscallBackend, TriplePathExecutor.JavaStatView {
    val executor = TriplePathExecutor(this, this)
    private var direct: StatOutcome? = null
    private var libc: StatOutcome? = null
    private var java: StatOutcome? = null
    private var confirm: PathState? = null
    private var started = 0
    private val output = mutableListOf<PathRow>()
    val rows get() = output.toList()

    override fun statSvc(path: String): StatOutcome {
        finish()
        check(targets[started++] == path)
        return backend.statSvc(path).also { direct = it }
    }
    override fun statLibc(path: String) = backend.statLibc(path).also { libc = it }
    override fun stat(path: String) = view.stat(path).also { java = it }
    override fun existenceSvc(path: String) = backend.existenceSvc(path).also { confirm = it }

    private fun StatOutcome?.reading() = when (this?.state) {
        null -> Reading.NOT_READ
        PathState.PRESENT -> Reading.PRESENT
        PathState.ABSENT -> Reading.ABSENT
        PathState.INACCESSIBLE -> if ((this as StatOutcome.Errno).permissionDenied) Reading.DENIED else Reading.READ_FAILED
    }

    fun finish() {
        if (started == 0) return
        val d = direct
        val l = libc
        val j = java
        val row = PathRow.newBuilder().setObservationId(started).setTargetId(started)
        val known = d != null && d.state != PathState.INACCESSIBLE
        // An exception at any executed step invalidates this target in the original collector.
        if (d == null || l == null || known && (j == null ||
                j.state != PathState.INACCESSIBLE && j.state != d.state && confirm == null)) {
            row.setDirect(Reading.READ_FAILED).setLibc(Reading.NOT_READ).setJava(Reading.NOT_READ)
                .setExistenceConfirmation(Reading.NOT_READ).setNativeDelta(Delta.NOT_OBSERVED)
                .setJavaDelta(Delta.NOT_OBSERVED)
        } else {
            row.setDirect(d.reading()).setLibc(l.reading()).setJava(j.reading())
                .setExistenceConfirmation(confirm?.let { Reading.valueOf(it.name) } ?: Reading.NOT_READ)
            if (d is StatOutcome.Ok) {
                row.setKind(when (d.mode and 0xf000L) {
                    0x8000L -> FileKind.REGULAR
                    0x4000L -> FileKind.DIRECTORY
                    else -> FileKind.OTHER
                }).setExecutable(d.mode and 0x49L != 0L)
            }
            row.setNativeDelta(when {
                !known || l.state == PathState.INACCESSIBLE -> Delta.NOT_COMPARABLE
                d.state != l.state -> Delta.EXISTENCE_MISMATCH
                d == l -> Delta.MATCH
                d.exists -> Delta.STAT_FIELD_MISMATCH
                else -> Delta.ERRNO_MISMATCH
            })
            row.setJavaDelta(when {
                j == null -> Delta.NOT_OBSERVED
                j.state == PathState.INACCESSIBLE -> Delta.NOT_COMPARABLE
                d.state != j.state -> if (confirm == d.state) Delta.EXISTENCE_MISMATCH else Delta.NOT_COMPARABLE
                d is StatOutcome.Ok && j is StatOutcome.Ok && d.size != j.size -> Delta.SIZE_MISMATCH
                else -> Delta.MATCH
            })
        }
        output.add(row.build())
        direct = null
        libc = null
        java = null
        confirm = null
    }
}
