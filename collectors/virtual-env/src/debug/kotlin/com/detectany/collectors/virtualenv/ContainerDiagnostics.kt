package com.detectany.collectors.virtualenv

import android.content.Context
import android.os.Build
import android.os.Process
import com.detectany.core.model.Finding

/** AV-FR-002. Debug only. This comparison has no route to production findings. */
internal object ContainerDiagnostics {
    fun runtime(context: Context, tier: com.detectany.core.model.ScanTier) = RuntimeIdentityMonitor.scan(context, tier)

    private const val MAX_PATH = 4096
    private const val MAX_CGROUP = 16 * 1024
    private val packageSegment = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*")
    private val userSegment = Regex("[0-9]+")
    private val groupUid = Regex("uid_([0-9]+)")

    enum class State { NORMAL, SUSPICIOUS, DETECTED, UNAVAILABLE }

    fun state(approved: Boolean, anomaly: Boolean, ready: Boolean): State = when {
        approved -> State.DETECTED
        anomaly -> State.SUSPICIOUS
        !ready -> State.UNAVAILABLE
        else -> State.NORMAL
    }

    fun collect(context: Context, input: ContainerInputs, baseline: List<Finding>): Map<String, String> = compare(
        input,
        isolated = Reading.read { Build.VERSION.SDK_INT >= 28 && Process.isIsolated() },
        data = Reading.read { context.dataDir?.absolutePath },
        code = Reading.read { context.packageCodePath },
        source = Reading.read { context.applicationInfo.sourceDir },
        baseline = baseline,
    )

    private fun validPath(path: String): Boolean =
        path.length <= MAX_PATH && path.startsWith('/') && '\u0000' !in path &&
            path.drop(1).split('/').none { it.isEmpty() || it == "." || it == ".." }

    private fun owner(path: String): String? {
        val parts = path.split('/')
        if (parts.getOrNull(1) != "data") return null
        val name = when (parts.getOrNull(2)) {
            "data" -> parts.getOrNull(3)
            "user", "user_de" -> if (parts.getOrNull(3)?.matches(userSegment) == true) parts.getOrNull(4) else null
            else -> null
        }
        return name?.takeIf(packageSegment::matches)
    }

    // Only compare the primary APK views. Neither is an independent vote.
    private class PathView(val status: String, val other: String? = null)

    private fun paths(self: String, a: Reading<String>, b: Reading<String>, apk: Boolean): PathView {
        val first = a.value ?: return PathView(a.failure ?: "EMPTY")
        val second = b.value ?: return PathView(b.failure ?: "EMPTY")
        if (first.length > MAX_PATH || second.length > MAX_PATH) return PathView("TRUNCATED")
        if (!validPath(first) || !validPath(second)) return PathView("MALFORMED")
        if (apk) {
            if (!first.endsWith(".apk") || !second.endsWith(".apk") ||
                first.substringAfterLast('/').startsWith("split_") ||
                second.substringAfterLast('/').startsWith("split_")) return PathView("NOT_APPLICABLE")
            if (first != second) return PathView("CONFLICT")
            if (first.startsWith("/data/app/")) return PathView("INSTALL")
        }
        val root = owner(first) ?: return PathView("UNKNOWN")
        val peer = owner(second) ?: return PathView("UNKNOWN")
        return when {
            root != peer -> PathView("CONFLICT")
            root == self -> PathView("SELF")
            else -> PathView("OTHER", root)
        }
    }

    private fun control(input: ContainerInputs): String {
        val text = input.cgroup.value ?: return input.cgroup.failure ?: "EMPTY"
        if (text.length > MAX_CGROUP) return "TRUNCATED"
        val ids = mutableSetOf<Int>()
        for (line in text.lineSequence()) {
            val path = line.split(':', limit = 3).getOrNull(2) ?: continue
            for (part in path.split('/')) {
                if (!part.startsWith("uid_")) continue
                val value = groupUid.matchEntire(part)?.groupValues?.get(1)?.toIntOrNull() ?: return "MALFORMED"
                ids += value
            }
        }
        return when {
            ids.isEmpty() -> "UNKNOWN"
            ids.size > 1 -> "CONFLICT"
            input.uid in ids -> "SELF"
            else -> "OTHER"
        }
    }

    fun compare(
        input: ContainerInputs,
        isolated: Reading<Boolean>,
        data: Reading<String>,
        code: Reading<String>,
        source: Reading<String>,
        baseline: List<Finding> = input.baseline(),
    ): Map<String, String> {
        val packages = input.packages.value
        val uid = when {
            isolated.value == null -> isolated.failure ?: "UNAVAILABLE"
            isolated.value -> "NOT_APPLICABLE"
            packages.isNullOrEmpty() -> input.packages.failure ?: "EMPTY"
            packages.any { it.isBlank() } -> "MALFORMED"
            input.self in packages -> "SELF"
            else -> "OTHER"
        }
        val group = control(input)
        val directory = paths(input.self, input.parent, data, apk = false)
        val apk = paths(input.self, code, source, apk = true)
        val others = setOfNotNull(directory.other, apk.other)
        val conflict = others.size > 1
        val linked = uid == "OTHER" && !conflict && others.singleOrNull()?.let { it in packages.orEmpty() } == true
        val ready = (uid == "SELF" || uid == "OTHER") &&
            (directory.status == "SELF" || directory.status == "OTHER")
        val anomaly = uid == "OTHER" || directory.other != null || apk.other != null || group == "OTHER"
        val result = state(approved = false, anomaly = anomaly, ready = ready)
        return mapOf(
            "av.state" to result.name,
            "av.required" to if (ready) "AVAILABLE" else "LIMITED",
            "av.uid" to uid,
            "av.group" to group,
            "av.data" to directory.status,
            "av.apk" to apk.status,
            "av.link" to when {
                conflict -> "CONFLICT"
                linked -> "LINKED"
                else -> "NONE"
            },
            "av.legacyUid" to baseline.any { it.ruleId == "virtual.uid_mismatch" }.toString(),
            "av.legacyPath" to baseline.any { it.ruleId == "virtual.container.path" }.toString(),
        )
    }
}
