package com.detectany.app

import android.os.Build
import android.os.Bundle
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.fsprobe.PathProbeCollector
import com.detectany.core.model.PathCoverage
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ScanTier
import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.PathState
import com.detectany.core.nativeplatform.StatOutcome
import com.detectany.core.nativeplatform.SyscallJni
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.data.signature.BundledSignatureDb
import java.io.File
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt in with -e directoryReview 1. Do not log file contents, child names or private paths. */
class DirectoryAccessTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val executor = TriplePathExecutor(JniSyscallBackend)

    private fun emit(row: String) {
        inst.sendStatus(2, Bundle().apply { putString("directoryReview", row) })
    }

    private fun errno(result: StatOutcome) = when (result) {
        is StatOutcome.Ok -> 0
        is StatOutcome.Errno -> result.code
    }

    private fun access(result: LongArray): Long {
        require(result.size == 2)
        return if (result[0] == 0L) 0L else result[1]
    }

    private fun open(path: String): Int = try {
        val fd = Os.open(path, OsConstants.O_RDONLY or OsConstants.O_CLOEXEC or
            OsConstants.O_NONBLOCK or OsConstants.O_NOFOLLOW, 0)
        Os.close(fd)
        0
    } catch (e: ErrnoException) {
        e.errno
    }

    private fun sample(label: String, file: File, listDirectory: Boolean = false): Int {
        val path = file.path
        val diff = executor.probe(path)
        val modes = listOf(OsConstants.F_OK, OsConstants.R_OK, OsConstants.X_OK)
        val checks = modes.joinToString(",") {
            "${access(SyscallJni.accessLibc(path, it))}/${access(SyscallJni.accessSvc(path, it))}"
        }
        val listing = if (listDirectory) (file.list() != null).toString() else "na"
        emit("$label exists=${file.exists()} stat=${errno(diff.libc)}/${errno(diff.svc)} " +
            "frx=$checks open=${open(path)} list=$listing consistent=${diff.clean}")
        return errno(diff.svc)
    }

    @Test
    fun compareRestrictedPaths() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("directoryReview") == "1")
        val context = inst.targetContext
        assertEquals(context.applicationInfo.uid, Process.myUid())
        assertTrue(Process.myUid() != 0)
        val domain = File("/proc/self/attr/current").readText().split(':').getOrNull(2)
        emit("uid=${Process.myUid()} domain=$domain")
        val cache = context.cacheDir
        assertEquals(0, sample("private", cache, true))
        assertEquals(OsConstants.ENOENT, sample("privateMissing", File(cache, UUID.randomUUID().toString())))
        sample("data", File("/data"))
        sample("adb", File("/data/adb"), true)
        sample("absentControl", File("/data/adb/.detectany_absent_control"))
        sample("modules", File("/data/adb/modules"), true)

        val (paths, otherPaths) = BundledSignatureDb.toEntries().paths.partition { it.path.startsWith("/data/adb/") }
        assertTrue(paths.isNotEmpty())
        paths.forEach { sample(it.id, File(it.path)) }
        val input = ScanInput(ScanTier.L2, Build.VERSION.SDK_INT, context.applicationInfo.targetSdkVersion, null, null)
        val result = PathProbeCollector(paths).collect(input)
        val counts = requireNotNull(PathCoverage.from(result))
        emit("C1 status=${result.status} probed=${counts.probed} $counts findings=${result.findings.size}")
        assertEquals(paths.size, counts.probed)
        assertEquals(0, counts.failed)
        val parent = PathProbeCollector(listOf(paths.first().copy(id = "test.parent", path = "/data/adb"))).collect(input)
        val parentCounts = requireNotNull(PathCoverage.from(parent))
        emit("parent status=${parent.status} $parentCounts findings=${parent.findings.size}")
        if (parentCounts.inaccessible == 1) assertTrue(parent.findings.isEmpty())

        // Account for limits outside the directory subset using metadata only.
        for (entry in otherPaths) {
            val stat = JniSyscallBackend.statSvc(entry.path)
            if (stat.state == PathState.INACCESSIBLE) {
                emit("otherInaccessible id=${entry.id} errno=${errno(stat)}")
            }
        }
    }
}
