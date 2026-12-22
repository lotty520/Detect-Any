package com.detectany.core.nativeplatform

import java.io.File

/**
 * Compare Java, libc and direct observations of the same path. Native disagreements carry more
 * weight than differences in Java semantics.
 */
class TriplePathExecutor(
    private val backend: SyscallBackend,
    private val javaView: JavaStatView = FileJavaStatView(),
) {

    /** Inject the Java view in host tests. */
    fun interface JavaStatView {
        fun stat(path: String): StatOutcome
    }

    /** Use java.io.File for the application view. */
    class FileJavaStatView : JavaStatView {
        override fun stat(path: String): StatOutcome {
            val f = File(path)
            return if (f.exists()) {
                StatOutcome.Ok(
                    dev = -1, // Java exposes no device number.
                    ino = -1,
                    mode = if (f.isDirectory) 0x4000 else 0x8000,
                    uid = -1,
                    gid = -1,
                    size = f.length(),
                    mtimeSec = f.lastModified() / 1000L,
                )
            } else {
                StatOutcome.Errno(ENOENT)
            }
        }
    }

    enum class MismatchKind { SVC_LIBC_FIELDS, SVC_LIBC_EXISTENCE, SVC_LIBC_ERRNO, JAVA_NATIVE_EXISTENCE, JAVA_NATIVE_SIZE }

    data class Mismatch(val kind: MismatchKind, val detail: String)

    data class TripleDiff(
        val path: String,
        val svc: StatOutcome,
        val libc: StatOutcome,
        val svcVsLibc: Mismatch?,
        val javaVsNative: Mismatch?,
    ) {
        val clean: Boolean get() = svcVsLibc == null && javaVsNative == null
    }

    fun probe(path: String): TripleDiff {
        val svc = backend.statSvc(path)
        val libc = backend.statLibc(path)
        return TripleDiff(
            path = path,
            svc = svc,
            libc = libc,
            svcVsLibc = compareSvcLibc(path, svc, libc),
            javaVsNative = if (svc.state == PathState.INACCESSIBLE) null else compareJavaNative(path, javaView.stat(path), svc),
        )
    }

    private fun compareSvcLibc(path: String, svc: StatOutcome, libc: StatOutcome): Mismatch? {
        // Keep both raw outcomes in TripleDiff. A denied or failed view is not an absence claim.
        if (svc.state == PathState.INACCESSIBLE || libc.state == PathState.INACCESSIBLE) return null
        return when {
            svc is StatOutcome.Ok && libc is StatOutcome.Ok -> {
                val diffs = buildList {
                    if (svc.dev != libc.dev) add("dev(${libc.dev}->${svc.dev})")
                    if (svc.ino != libc.ino) add("ino(${libc.ino}->${svc.ino})")
                    if (svc.mode != libc.mode) add("mode(${libc.mode}->${svc.mode})")
                    if (svc.uid != libc.uid) add("uid(${libc.uid}->${svc.uid})")
                    if (svc.gid != libc.gid) add("gid(${libc.gid}->${svc.gid})")
                    if (svc.size != libc.size) add("size(${libc.size}->${svc.size})")
                    if (svc.mtimeSec != libc.mtimeSec) add("mtime(${libc.mtimeSec}->${svc.mtimeSec})")
                }
                if (diffs.isEmpty()) null else Mismatch(MismatchKind.SVC_LIBC_FIELDS, diffs.joinToString(","))
            }

            svc.exists != libc.exists ->
                Mismatch(MismatchKind.SVC_LIBC_EXISTENCE, "svc=${svc.existsStr} libc=${libc.existsStr} path=$path")

            svc is StatOutcome.Errno && libc is StatOutcome.Errno && svc.code != libc.code ->
                Mismatch(MismatchKind.SVC_LIBC_ERRNO, "svc errno=${svc.code} libc errno=${libc.code}")

            else -> null
        }
    }

    private fun compareJavaNative(path: String, java: StatOutcome, svc: StatOutcome): Mismatch? {
        if (java.state == PathState.INACCESSIBLE) return null
        if (java.exists != svc.exists) {
            // File.exists() tests access(F_OK). Confirm a candidate disagreement with the same
            // operation. A change between stat and access cannot establish a stable mismatch.
            if (backend.existenceSvc(path) != svc.state) return null
            return Mismatch(MismatchKind.JAVA_NATIVE_EXISTENCE, "java=${java.existsStr} svc=${svc.existsStr} path=$path")
        }
        if (java is StatOutcome.Ok && svc is StatOutcome.Ok && java.size != svc.size) {
            return Mismatch(MismatchKind.JAVA_NATIVE_SIZE, "java size=${java.size} svc size=${svc.size} path=$path")
        }
        return null
    }

    private val StatOutcome.existsStr: String get() = if (exists) "exists" else "missing"

    companion object {
        const val ENOENT = 2
    }
}
