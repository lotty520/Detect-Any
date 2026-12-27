package com.detectany.collectors.virtualenv

import android.content.Context
import android.os.Process
import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import java.io.File
import java.io.IOException

/** Local to one C10 call. Never stringify, cache or export the underlying observations. */
internal class Reading<T> private constructor(val value: T?, val failure: String?) {
    companion object {
        fun <T> read(block: () -> T?): Reading<T> = try {
            val value = block()
            Reading(value, if (value == null) "EMPTY" else null)
        } catch (_: SecurityException) {
            Reading(null, "DENIED")
        } catch (_: IOException) {
            Reading(null, "UNAVAILABLE")
        } catch (_: RuntimeException) {
            Reading(null, "UNAVAILABLE")
        } catch (_: LinkageError) {
            Reading(null, "UNSUPPORTED")
        }
    }
}

internal class ContainerInputs(
    val self: String,
    val uid: Int,
    val packages: Reading<Array<String>>,
    val cgroup: Reading<String>,
    val parent: Reading<String>,
) {
    // Keep the production decision independent of all candidate observations.
    fun baseline(facts: VirtualObservation? = null): List<Finding> = buildList {
        val missing = ContainerMatching.packageMissing(packages.value, self)
        val mismatch = ContainerMatching.cgroupUidMismatch(cgroup.value.orEmpty(), uid)
        facts?.missing = missing.takeUnless { packages.value.isNullOrEmpty() }
        facts?.mismatch = mismatch.takeIf { cgroup.value != null }
        facts?.path = parent.value?.let { ContainerMatching.pathMismatch(it, self) }
        if (missing || mismatch) {
            add(Finding(
                "virtual.uid_mismatch", CollectorId.C10_VIRTUAL_ENV, Confidence.C,
                Finding.Category.VIRTUAL_ENV, null, "Process ownership differs from the package or control group.",
                mapOf("pkgMissing" to missing.toString(), "cgroupMismatch" to mismatch.toString()),
            ))
        }
        ContainerMatching.pathFinding(parent.value, self)?.let(::add)
    }

    companion object {
        fun capture(context: Context): ContainerInputs {
            val uid = Process.myUid()
            return ContainerInputs(
                context.packageName, uid,
                Reading.read { context.packageManager.getPackagesForUid(uid) },
                Reading.read { File("/proc/self/cgroup").readText() },
                Reading.read { context.filesDir?.parentFile?.absolutePath },
            )
        }
    }
}
