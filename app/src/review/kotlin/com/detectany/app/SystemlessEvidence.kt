package com.detectany.app

import com.detectany.collectors.fsprobe.MountEntry
import com.detectany.core.model.CollectorId.C2_MOUNT
import com.detectany.core.model.Finding
import com.detectany.feature.report.ReportPresenter

internal enum class SlmState { HIT, MISS, UNKNOWN, OFF }
internal enum class SlmLink { NEW, OVERLAP, NONE, UNKNOWN }
internal enum class SlmLayout { ABSOLUTE, RELATIVE, DIRECTORY, IMAGE, OTHER, HYBRID }

internal data class SlmObservation(
    val target: SlmTarget, val reason: SlmReason, val layout: SlmLayout = SlmLayout.OTHER,
    val original: Boolean = false, val referenced: Boolean = false, val link: SlmLink = SlmLink.NONE,
    val flags: OverlayFlags = OverlayFlags(), val template: TemplateStatus = TemplateStatus.NONE,
) {
    val state get() = when (reason) {
        SlmReason.OFF -> SlmState.OFF
        SlmReason.STRUCTURE -> SlmState.HIT
        SlmReason.LAYERED, SlmReason.NOT_RO, SlmReason.ABSENT, SlmReason.HIDDEN,
        SlmReason.WRITABLE, SlmReason.OTHER, SlmReason.ORIGINAL -> SlmState.MISS
        else -> SlmState.UNKNOWN
    }
    // Only closed enums and counters cross the test boundary. A link is a simulation.
    fun receipt() = listOf(target, state, reason, layout, original, referenced, link).joinToString(" ")
    fun receiptV2() = listOf(receipt(), flags.mount, flags.superblock, flags.effective, flags.explicit, template)
        .joinToString(" ")
}

private val contentRoots = listOf("/data/adb/metamodule/mnt", "/data/adb/modules/meta-overlayfs/mnt")
private val moduleId = Regex("[A-Za-z][A-Za-z0-9._-]*")

private fun modulePath(path: String, base: String, point: String): Boolean {
    if (!path.startsWith("$base/")) return false
    val suffix = path.removePrefix("$base/")
    val module = suffix.substringBefore('/')
    return moduleId.matches(module) && suffix == module + point
}

private fun MountIndex.overlay(
    target: SlmTarget, e: MountEntry, relativeVerified: Boolean,
): SlmObservation {
    fun result(reason: SlmReason, layout: SlmLayout = SlmLayout.OTHER) = SlmObservation(target, reason, layout)
    if (e.fstype != "overlay" || e.root != "/") return result(SlmReason.OTHER)
    // Reject alternative encodings before splitting. Never reinterpret part of an escaped
    // delimiter as a fresh key, or infer the original target from a decoded prefix.
    for (opts in listOf(e.mountOpts, e.superOpts)) {
        val keys = opts.map { it.substringBefore('=') }
        if (keys.distinct().size != keys.size || keys.any { it.isEmpty() } ||
            opts.any { '\\' in it } || ("ro" in opts && "rw" in opts)
        ) return result(SlmReason.MALFORMED)
        if ("rw" in opts || "upperdir" in keys || "workdir" in keys) return result(SlmReason.WRITABLE)
        if ("ro" !in opts || keys.any { it.startsWith("lowerdir") && it != "lowerdir" })
            return result(SlmReason.MALFORMED)
    }
    if (e.mountOpts.any { it.substringBefore('=') == "lowerdir" }) return result(SlmReason.MALFORMED)
    val lower = e.superOpts.singleOrNull { it.startsWith("lowerdir=") } ?: return result(SlmReason.MALFORMED)
    val layers = lower.substringAfter('=').split(':')
    if (layers.size > MountIndex.LAYERS) return result(SlmReason.LIMIT)
    if (layers.distinct().size != layers.size || layers.any { it.isEmpty() }) return result(SlmReason.MALFORMED)
    val last = layers.last()
    val relative = last.startsWith("./")
    for ((i, path) in layers.withIndex()) {
        val prefix = if (relative && i == layers.lastIndex) "./" else "/"
        if (!path.startsWith(prefix) || path.removePrefix(prefix).split('/').any { it in setOf("", ".", "..") })
            return result(SlmReason.MALFORMED)
    }
    val point = target.path
    if (relative) {
        if (!relativeVerified || target != SlmTarget.O2 || visibility("/system") != null ||
            "/system/" + last.removePrefix("./") != point) return result(SlmReason.RELATIVE)
    } else if (last != point) return result(SlmReason.OTHER)
    if (layers.size < 2 || contentRoots.none { root ->
            layers.dropLast(1).all { modulePath(it, root, point) }
        }) return result(SlmReason.OTHER)
    return result(SlmReason.STRUCTURE, if (relative) SlmLayout.RELATIVE else SlmLayout.ABSOLUTE)
}

// SLM2-FR-002. The test root is available only to explicitly opted-in host fixtures.
// No device staging root is independently verified for Hybrid Mount 6.2.6.
private fun MountIndex.overlayV2(
    target: SlmTarget, entry: MountEntry, relativeVerified: Boolean, hybridFixture: Boolean,
): SlmObservation {
    if (entry.fstype != "overlay" || entry.root != "/") return SlmObservation(target, SlmReason.OTHER)
    val parsed = OverlayReview.parse(entry)
    fun result(reason: SlmReason, layout: SlmLayout = SlmLayout.OTHER, status: TemplateStatus = TemplateStatus.NONE) =
        SlmObservation(target, reason, layout, flags = parsed.flags, template = status)
    parsed.reason?.let { return result(it) }
    val last = parsed.layers.last()
    val layers = parsed.layers.dropLast(1)
    val point = target.path
    val relative = last.startsWith("./")
    if (!relative && last != point) return result(SlmReason.OTHER)
    if (layers.isEmpty()) return result(SlmReason.OTHER)
    val roots = layers.map { path -> contentRoots.singleOrNull { modulePath(path, it, point) } }.distinct()
    if (roots.size > 1) return result(SlmReason.AMBIGUOUS, status = TemplateStatus.CONFLICT)
    if (relative && (roots.single() == null || !relativeVerified || target != SlmTarget.O2 ||
            last != "./etc" || visibility("/system") != null)) return result(SlmReason.RELATIVE)
    if (roots.single() != null) {
        val layout = if (relative) SlmLayout.RELATIVE else SlmLayout.ABSOLUTE
        return result(SlmReason.STRUCTURE, layout, TemplateStatus.VERIFIED)
    }
    if (target != SlmTarget.O2 || layers.any { it.startsWith("/mnt/vendor/") || !it.endsWith(point) })
        return result(SlmReason.OTHER)
    val prefixes = layers.map { it.removeSuffix(point).substringBeforeLast('/') }.distinct()
    if (layers.none { it.startsWith("/mnt/") }) return result(SlmReason.OTHER)
    if (prefixes.size != 1) return result(SlmReason.AMBIGUOUS, status = TemplateStatus.CONFLICT)
    if (hybridFixture && layers.all { modulePath(it, "/mnt/test_root/session", point) })
        return result(SlmReason.STRUCTURE, SlmLayout.HYBRID, TemplateStatus.VERIFIED)
    val shape = prefixes.single().split('/').size == 4
    return result(SlmReason.UNVERIFIED, if (shape) SlmLayout.HYBRID else SlmLayout.OTHER, TemplateStatus.UNVERIFIED)
}

// SLM-FR-002. Only host fixtures currently provide same-object corroboration.
// Neither a file extension nor external ground truth supplies an application observation.
internal class FileProof(val entry: MountEntry, val regular: Boolean)

private fun MountIndex.fileEvidence(entry: MountEntry, proof: FileProof?): SlmObservation {
    val target = SlmTarget.F1
    fun result(reason: SlmReason, layout: SlmLayout = SlmLayout.OTHER) = SlmObservation(target, reason, layout)
    fun same(anchor: MountEntry) = entry.dev == anchor.dev && entry.source == anchor.source &&
        entry.fstype == anchor.fstype
    if (entry.fstype == "overlay") return result(SlmReason.OTHER)
    val system = if (at("/system").isEmpty()) "/" else "/system"
    if (visibility(system) != null) return result(SlmReason.ANCHOR)
    val stock = at(system).single()
    val original = if (system == "/") target.path else target.path.removePrefix(system)
    if (same(stock)) {
        if (stock.root != "/" || entry.root != original) return result(SlmReason.ANCHOR)
        return result(when {
            proof?.entry !== entry -> SlmReason.FILE_UNKNOWN
            proof.regular -> SlmReason.ORIGINAL
            else -> SlmReason.OTHER
        })
    }
    val anchors = (listOf("/data") + contentRoots).filter { point ->
        at(point).any(::same)
    }
    val point = anchors.singleOrNull() ?: return result(SlmReason.ANCHOR)
    if (visibility(point) != null || at(point).single().root != "/" ||
        entry.fstype !in setOf("ext4", "f2fs") || '\\' in entry.root) return result(SlmReason.ANCHOR)
    val directory = point == "/data"
    val layout = if (directory) SlmLayout.DIRECTORY else SlmLayout.IMAGE
    if (!modulePath(entry.root, if (directory) "/adb/modules" else "", target.path))
        return result(SlmReason.ANCHOR)
    return result(when {
        proof?.entry !== entry -> SlmReason.FILE_UNKNOWN
        !proof.regular -> SlmReason.OTHER
        else -> SlmReason.STRUCTURE
    }, layout)
}

internal fun SlmRound.evaluate(
    relativeVerified: Boolean = false, proof: FileProof? = null, revision: Int = 1, hybridFixture: Boolean = false,
): List<SlmObservation> {
    if (revision != 1 && (revision != 2 || mode != SlmMode.OVERLAY || failure == SlmReason.OFF)) return emptyList()
    val c2 = report?.collectorResults?.singleOrNull { it.collector == C2_MOUNT }
    val refs = if (failure == null && report != null)
        ReportPresenter.present(report).rootCorrelation?.evidenceIndices.orEmpty().toSet() else emptySet()
    val offset = report?.collectorResults?.takeWhile { it !== c2 }?.sumOf { it.findings.size } ?: 0
    val targets = if (revision == 2) listOf(SlmTarget.O1, SlmTarget.O2) else SlmTarget.entries
    return targets.map { target ->
        val enabled = when (mode) {
            SlmMode.BOTH -> true
            SlmMode.OVERLAY -> target != SlmTarget.F1
            SlmMode.FILE -> target == SlmTarget.F1
            SlmMode.OFF -> false
        }
        if (!enabled) return@map SlmObservation(target, SlmReason.OFF)
        if (failure != null) return@map SlmObservation(target, failure)
        if (table == null || c2 == null || report == null) return@map SlmObservation(target, SlmReason.UNAVAILABLE)
        val point = target.path
        val problem = table.visibility(point)
        val entry = table.at(point).singleOrNull()
        val matches = c2.findings.withIndex().filter { (_, f) ->
            f.collector == C2_MOUNT && f.category == Finding.Category.ROOT_USERSPACE &&
                f.ruleId == "mount.overlay." + point.hashCode().toUInt() &&
                f.raw["mountPoint"] == point && f.raw["fstype"] == "overlay"
        }
        val item = matches.singleOrNull()
        val conflictingId = revision == 2 && c2.findings.any {
            it.ruleId == "mount.overlay." + point.hashCode().toUInt() && it.raw["mountPoint"] != point
        }
        val mismatch = c2.findings.any {
            it.raw["mountPoint"] == point && it.ruleId.startsWith("mount.fstype_cross.")
        } || (target == SlmTarget.O2 && c2.meta["systemEtcStatfs"] == "mismatch")
        val result = when {
            problem != null -> SlmObservation(target, problem)
            entry == null -> SlmObservation(target, SlmReason.AMBIGUOUS)
            mismatch -> SlmObservation(target, SlmReason.TYPE)
            target == SlmTarget.F1 -> table.fileEvidence(entry, proof)
            revision == 2 -> table.overlayV2(target, entry, relativeVerified, hybridFixture)
            else -> table.overlay(target, entry, relativeVerified)
        }
        val wasRoot = matches.any { offset + it.index in refs }
        val link = when {
            target == SlmTarget.F1 || result.state != SlmState.HIT || matches.isEmpty() -> SlmLink.NONE
            conflictingId || item == null || entry == null || !baseline -> SlmLink.UNKNOWN
            else -> {
                val f = item.value
                val index = offset + item.index
                val mark = c2.meta["root." + item.index]
                val source = f.raw["source"]
                when {
                    report.findings.getOrNull(index) !== f || (source != null && source != entry.source) ||
                        (mark != null && mark != f.ruleId) || (mark != null) != wasRoot ||
                        (source != null) != wasRoot -> SlmLink.UNKNOWN
                    wasRoot -> SlmLink.OVERLAP
                    else -> SlmLink.NEW
                }
            }
        }
        result.copy(original = matches.isNotEmpty(), referenced = wasRoot, link = link)
    }
}
