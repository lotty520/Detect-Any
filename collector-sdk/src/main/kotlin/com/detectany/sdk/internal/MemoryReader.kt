package com.detectany.sdk.internal

import com.detectany.core.nativeplatform.ObservedSmaps
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.nativeplatform.views.MapEntry
import com.detectany.core.nativeplatform.views.MapsParser
import com.detectany.core.nativeplatform.views.installationRows
import com.detectany.protocol.memorytrial.*
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.MountMemoryTargets
import java.io.File

/** Reads this process only. Loader and mapping snapshots are ordered within one worker. */
internal class MemoryReader(
    private val table: MountMemoryTargets,
    private val installation: () -> Pair<String?, Array<String>?>,
    private val loaders: () -> List<String> = { ProbeJni.solist().toList() },
    private val mappings: () -> List<MapEntry> = {
        MapsParser.parseSnapshot(File("/proc/self/maps").procBytes(8 * 1024 * 1024))
    },
    private val dirtyPages: (LongArray) -> Int = { ObservedSmaps.count(it, null) },
    private val visibility: () -> Int = { ProbeJni.rwxSelfProbe() },
    private val descriptors: () -> List<String> = { ProbeJni.fdNames().toList() },
) : FullCollectorSdk.Reader {
    override fun read(): FullCollectorSdk.Snapshot {
        // Reversing these two reads can classify a newly loaded library as uncovered.
        val linked = loaders()
        require(linked.size <= 1024)
        val maps = mappings()
        require(maps.size in 1..16384)
        val out = MemorySample.newBuilder().setVersion(1)
            .setMappings(maps.size).setLoaders(linked.size)
            .setExecAnon(maps.count { it.executable && it.path == null })
        val fragments = table.fragments
        var needsDirty = false
        for (entry in maps) {
            val path = entry.path ?: continue
            val memory = path.contains("memfd:")
            val first = path.contains(table.backings[0])
            if (memory || first || path.contains(fragments[0]) || path.contains(fragments[1]) ||
                path.contains(fragments[2].substringBeforeLast('.')) || path.contains(fragments[4])) needsDirty = true
            val backing = when {
                !memory -> 0
                path.contains(table.backings[1]) -> 2
                first -> 1
                else -> 0
            }
            val fragment = when {
                path.contains(fragments[0], true) -> 2
                fragments.any { path.contains(it, true) } -> 1
                else -> 0
            }
            if (backing != 0 || fragment != 0) {
                require(out.labelsCount < 64)
                out.addLabels(Label.newBuilder().setBacking(backing).setFragment(fragment))
            }
        }
        val modified = if (needsDirty) {
            val seen = HashSet<Long>()
            val starts = maps.asSequence().filter { seen.add(it.start) && it.executable &&
                it.path?.contains("libart") == true }.map { it.start }.toList().toLongArray()
            require(starts.size <= 1024)
            starts.sort()
            dirtyPages(starts).also { require(it in 0..starts.size) }
        } else 0
        val visible = when (visibility()) {
            -1 -> Visibility.UNAVAILABLE
            0 -> Visibility.INVISIBLE
            1 -> Visibility.VISIBLE
            else -> error("Unexpected visibility")
        }
        val fds = descriptors().count { it.startsWith("/data/adb") }
        val uncovered = linked.count { row ->
            val name = row.substringBefore('\t')
            val address = row.substringAfter('\t').toLongOrNull() ?: return@count false
            name != "[anon-linker]" && name.isNotBlank() && maps.none { address >= it.start && address < it.end }
        }
        require(modified <= 64 && fds <= 64 && uncovered <= 64)
        out.setSmapsRead(needsDirty).setDirty(modified).setVisibility(visible)
            .setDescriptors(fds).setUncovered(uncovered).setReviewed(false).setTarget(0)
        if (visible != Visibility.UNAVAILABLE) sources(out, maps, linked)
        return FullCollectorSdk.Snapshot(out.build().toByteArray())
    }

    private fun sources(out: MemorySample.Builder, maps: List<MapEntry>, linked: List<String>) {
        val (base, splits) = try {
            installation()
        } catch (_: SecurityException) {
            return
        } catch (_: LinkageError) {
            return
        }
        val rows = installationRows(base, splits, maps, linked) ?: return
        out.setReviewed(true).setTarget(rows.target ?: 0)
        for (module in rows.modules) {
            val role = when (module.name ?: continue) {
                "libdetectany_native.so" -> Role.ANCHOR
                in table.engines -> Role.ENGINE
                in table.bridges -> Role.BRIDGE
                else -> continue
            }
            require(out.sourcesCount < 64)
            out.addSources(Source.newBuilder().setRole(role).setRoot(module.root ?: 0))
        }
    }
}
