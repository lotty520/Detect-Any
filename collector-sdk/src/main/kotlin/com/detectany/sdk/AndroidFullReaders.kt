package com.detectany.sdk

import android.content.Context
import android.os.Build
import com.detectany.core.nativeplatform.views.MODULE_DIRECTORY
import com.detectany.core.nativeplatform.views.AppViews
import com.detectany.sdk.internal.AppReader
import com.detectany.sdk.internal.InstrumentReader
import com.detectany.sdk.internal.BehaviorReader
import com.detectany.sdk.internal.CodeReader
import com.detectany.sdk.internal.MemoryReader
import com.detectany.sdk.internal.PostureReader
import com.detectany.sdk.internal.ScreenReader
import com.detectany.sdk.internal.GuardReader
import com.detectany.sdk.internal.VirtualReader
import com.detectany.sdk.internal.MountReader
import com.detectany.core.nativeplatform.*
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.endpointtrial.*
import com.detectany.protocol.platformtrial.FullPaths
import com.detectany.protocol.platformtrial.FullProperties
import com.detectany.sdk.FullCollectorSdk.Reader
import com.detectany.sdk.FullCollectorSdk.Snapshot
import com.google.protobuf.ByteString
import java.io.File
import java.io.IOException
import java.security.MessageDigest

/** Android public v26 target order, target SDK 35. No bundled app lists, framework names or weights. */
object AndroidFullReaders {
    class Predicate(val prefix: String, val contains: String?)

    @JvmStatic
    @JvmOverloads
    fun v26(
        configuration: Int, paths: List<String>, endpoints: List<String>, properties: List<Predicate>,
        additional: Map<Slot, Reader> = emptyMap(),
    ): FullCollectorSdk {
        return create(configuration, paths, endpoints, properties, additional, null, null, null)
    }

    @JvmStatic
    @JvmOverloads
    fun v26WithMountMemory(
        configuration: Int, paths: List<String>, endpoints: List<String>, properties: List<Predicate>,
        context: Context, targets: MountMemoryTargets,
        certificates: MountMemoryTargets.CertificateReader? = null,
        additional: Map<Slot, Reader> = emptyMap(),
    ): FullCollectorSdk = create(configuration, paths, endpoints, properties, additional,
        context.applicationContext, targets, certificates)

    @JvmStatic
    @JvmOverloads
    fun v26WithCodeBehavior(
        configuration: Int, paths: List<String>, endpoints: List<String>, properties: List<Predicate>,
        context: Context, targets: MountMemoryTargets, behavior: BehaviorTargets,
        certificates: MountMemoryTargets.CertificateReader? = null,
        additional: Map<Slot, Reader> = emptyMap(),
    ): FullCollectorSdk = create(configuration, paths, endpoints, properties, additional,
        context.applicationContext, targets, certificates, behavior)

    /** In-process comparison only. Never persist or transmit the resulting app relation vector. */
    @JvmStatic
    @JvmOverloads
    fun v26Offline(
        configuration: Int, paths: List<String>, endpoints: List<String>, properties: List<Predicate>,
        context: Context, targets: MountMemoryTargets, behavior: BehaviorTargets,
        apps: LocalAppTargets, instrument: InstrumentTargets,
        certificates: MountMemoryTargets.CertificateReader? = null,
        endpoint: InstrumentTargets.EndpointReader? = null,
        additional: Map<Slot, Reader> = emptyMap(),
    ): FullCollectorSdk {
        require(apps.configuration == configuration)
        val app = context.applicationContext
        val readers = mutableMapOf<Slot, Reader>(
            Slot.APPS to AppReader(apps, { name, signing -> AppViews.query(app.packageManager, name, signing) }),
            Slot.INSTRUMENT to InstrumentReader(instrument, endpoint, {
                app.checkSelfPermission(android.Manifest.permission.INTERNET) ==
                    android.content.pm.PackageManager.PERMISSION_GRANTED
            }),
        )
        for ((slot, reader) in additional) require(readers.put(slot, reader) == null)
        return v26WithCodeBehavior(configuration, paths, endpoints, properties, app, targets, behavior,
            certificates, readers)
    }

    /** Attach these offline readers through the existing additional registry. */
    @JvmStatic
    fun platform(context: Context, virtual: VirtualTargets, services: LocalServiceTargets): Map<Slot, Reader> {
        val app = requireNotNull(context.applicationContext)
        return mapOf(Slot.VIRTUAL to VirtualReader(app, virtual), Slot.POSTURE to PostureReader(app, services))
    }

    @JvmStatic
    fun screen(context: Context, session: ScreenSession): Map<Slot, Reader> =
        mapOf(Slot.SCREEN to ScreenReader(requireNotNull(context.applicationContext), session))

    /** Uses the installed host's own guard-v1.bin. Collection is deferred until grant validation. */
    @JvmStatic
    fun guard(context: Context): Map<Slot, Reader> =
        mapOf(Slot.GUARD to GuardReader(requireNotNull(context.applicationContext)))

    private fun create(
        configuration: Int, paths: List<String>, endpoints: List<String>, properties: List<Predicate>,
        additional: Map<Slot, Reader>, context: Context?, targets: MountMemoryTargets?,
        certificates: MountMemoryTargets.CertificateReader?, behavior: BehaviorTargets? = null,
    ): FullCollectorSdk = FullCollectorSdk(configuration, sources(paths, endpoints, properties, additional,
        context, targets, certificates, behavior))

    /** Bind only the public Android v26 plan. No app table, service groups or active endpoint reader. */
    internal fun onlineSources(
        context: Context, paths: List<String>, endpoints: List<String>, properties: List<Predicate>,
        mounts: MountMemoryTargets, behavior: BehaviorTargets, instrument: InstrumentTargets,
        virtual: VirtualTargets, screen: ScreenSession, certificates: MountMemoryTargets.CertificateReader? = null,
    ): Map<Slot, Reader> {
        val configuration = AndroidOnlineV2.VERSION.configVersion
        require(screen.configuration == configuration && screen.packages.isEmpty())
        val app = requireNotNull(context.applicationContext)
        val additional = mapOf(
            Slot.INSTRUMENT to InstrumentReader(instrument),
            Slot.VIRTUAL to VirtualReader(app, virtual),
            Slot.POSTURE to PostureReader(app, LocalServiceTargets(configuration), includeServices = false),
            Slot.SCREEN to ScreenReader(app, screen, includeRemote = false),
            Slot.GUARD to GuardReader(app),
        )
        val readers = sources(paths, endpoints, properties, additional, app, mounts, certificates, behavior,
            online = true)
        check(readers.keys == AndroidOnlineV2.SLOTS.toSet())
        return readers
    }

    private fun sources(
        paths: List<String>, endpoints: List<String>, properties: List<Predicate>,
        additional: Map<Slot, Reader>, context: Context?, targets: MountMemoryTargets?,
        certificates: MountMemoryTargets.CertificateReader?, behavior: BehaviorTargets?, online: Boolean = false,
    ): Map<Slot, Reader> {
        require(paths.size == 33 && endpoints.size == 6 && properties.size == 5)
        val files = List(33) { paths[it] }
        val sockets = List(6) { endpoints[it] }
        val keys = List(5) { properties[it] }
        val values = files + sockets + keys.map { it.prefix } + keys.mapNotNull { it.contains }
        require(values.all { s -> s.length in 1..1024 && s.all { it.code in 32..126 } })
        val prefixes = listOf(keys[2].prefix.substringBeforeLast('.') + ".",
            keys[3].prefix.substringBeforeLast('.') + ".", keys[0].prefix)
        val ordered = files + "" + sockets + "" + keys.flatMap { listOf(it.prefix, it.contains.orEmpty()) } + prefixes
        val digest = MessageDigest.getInstance("SHA-256").digest(ordered.joinToString("\u0000").toByteArray())
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } ==
            "c78811ab7b64fa2443e556078e1a50e33a41eda62ac13d89dce97d5b1c69c67f")
        val readers = mutableMapOf(
            Slot.PATHS to Reader { paths(files) },
            Slot.PROPERTIES to FullCollectorSdk.PropertyReader { localCoverage ->
                properties(keys, prefixes, online || localCoverage, SystemPropertiesBridge().list(),
                    { File("/dev/__properties__").listFiles() }, PropJni::propGet)
            },
            Slot.ENDPOINTS to Reader { endpoints(sockets) },
        )
        if (targets != null) {
            val app = requireNotNull(context)
            readers[Slot.MOUNTS] = MountReader(targets, files.filter(MODULE_DIRECTORY::matches), certificates)
            readers[Slot.MEMORY] = MemoryReader(targets, {
                app.applicationInfo.let { it.sourceDir to it.splitSourceDirs }
            })
        }
        if (behavior != null) {
            readers[Slot.CODE] = CodeReader(requireNotNull(context))
            readers[Slot.BEHAVIOR] = BehaviorReader(behavior)
        }
        for ((slot, reader) in additional) require(readers.put(slot, reader) == null)
        return readers
    }

    private fun checkpoint() {
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
    }

    private fun paths(files: List<String>): Snapshot {
        NativePlatform.ensureLoaded()
        val executor = TriplePathExecutor(JniSyscallBackend)
        val states = ByteArray(files.size) { index ->
            checkpoint()
            pathCode(executor.probe(files[index])).toByte()
        }
        return Snapshot(FullPaths.newBuilder().setVersion(1).setStates(ByteString.copyFrom(states)).build().toByteArray())
    }

    internal fun pathCode(diff: TriplePathExecutor.TripleDiff): Int {
        val mode = (diff.svc as? StatOutcome.Ok)?.mode ?: 0L
        val state = when (diff.svc.state) {
            PathState.INACCESSIBLE -> return if ((diff.svc as? StatOutcome.Errno)?.permissionDenied == true) 1 else 0
            PathState.ABSENT -> 2
            PathState.PRESENT -> when {
                mode and 0xf000L == 0x4000L -> 3
                mode and 0xf000L == 0x8000L && mode and 0x49L != 0L -> 4
                else -> 5
            }
        }
        return state or (if (diff.svcVsLibc != null) 8 else 0) or (if (diff.javaVsNative != null) 16 else 0)
    }

    internal fun quickKeys(targets: List<String>) = listOf("ro.boot.verifiedbootstate") + targets +
        propertyPairs.flatMap { listOf(it.first, it.second) }

    private val propertyPairs = listOf(
        "ro.build.fingerprint" to "ro.bootimage.build.fingerprint",
        "ro.build.version.incremental" to "ro.vendor.build.version.incremental",
        "ro.build.tags" to "ro.bootimage.build.tags",
        "ro.product.model" to "ro.vendor.product.model",
        "ro.product.device" to "ro.vendor.product.device",
        "ro.product.brand" to "ro.vendor.product.brand",
    )

    internal class MissingPropertyList : IOException("Property enumeration unavailable")
    internal class MissingPropertyAreas : IOException("Property area enumeration unavailable")

    internal fun propertyAreas(values: Map<String, String>, list: () -> Array<File>?): Array<File> {
        if (values.isEmpty()) throw MissingPropertyList()
        return list() ?: throw MissingPropertyAreas()
    }

    private fun areaRows(files: Array<File>): List<Int> {
        val groups = mutableListOf<Int>()
        val rows = mutableListOf<Int>()
        // Match the v26 enumeration contract. Only dense, round-local groups leave this method.
        for (file in files) {
            checkpoint()
            val flags = (if (!file.canRead()) 1 else 0) or (if (file.length() == 0L) 2 else 0)
            if (flags == 0) continue
            if (rows.size >= 64) throw IOException("Property area limit")
            val tag = file.name.hashCode()
            if (tag !in groups) groups.add(tag)
            rows.add((groups.indexOf(tag) shl 2) or flags)
        }
        return rows
    }

    internal fun properties(
        keys: List<Predicate>, prefixes: List<String>, areaCoverage: Boolean,
        values: Map<String, String>, list: () -> Array<File>?, direct: (String) -> String?,
    ): Snapshot {
        if (values.isEmpty()) throw MissingPropertyList()
        val result = FullProperties.newBuilder().setVersion(if (areaCoverage) 2 else 1)
        // A directory failure must not discard independent readings or publish a partial group list.
        val rows = try {
            areaRows(propertyAreas(values, list))
        } catch (e: IOException) {
            if (!areaCoverage) throw e
            null
        } catch (e: SecurityException) {
            if (!areaCoverage) throw e
            null
        }
        if (areaCoverage) result.setAreasAvailable(rows != null)
        if (rows != null) result.addAllAreas(rows)
        for (key in keys) {
            checkpoint()
            result.addPredicates(values.any { (name, value) ->
                name.startsWith(key.prefix) && (key.contains == null || value.contains(key.contains))
            })
        }
        for ((a, b) in propertyPairs) {
            checkpoint()
            val left = values[a] ?: direct(a)
            val right = values[b] ?: direct(b)
            result.addPairs(when {
                left.isNullOrEmpty() || right.isNullOrEmpty() -> 0
                left == right -> 1
                else -> 2
            })
        }
        val boot = direct("ro.boot.verifiedbootstate") ?: values["ro.boot.verifiedbootstate"]
        result.setBoot(when (boot) { null -> 0; "green" -> 1; else -> 2 })
            .setDebug(values["ro.debuggable"] == "1").setTestKeys(values["ro.build.tags"]?.contains("test-keys") == true)
            .setResidue(boot == "green" && values.keys.any { name -> prefixes.any { name.startsWith(it) } })
        return Snapshot(result.build().toByteArray())
    }

    // The standalone profile uses the targetSdk 35 branch of ProbeCap.PROC_NET_UNIX.
    internal fun allowTable(api: Int) = api in 24..28

    private fun endpoints(names: List<String>): Snapshot {
        NativePlatform.ensureLoaded()
        val result = EndpointSample.newBuilder().setVersion(1).setProfile(26)
        result.table = if (!allowTable(Build.VERSION.SDK_INT)) UnixTable.RESTRICTED else try {
            val rows = File("/proc/net/unix").bufferedReader().useLines { relations(it, names) }
            result.addAllRelations(rows)
            UnixTable.READ
        } catch (_: IOException) {
            UnixTable.READ_FAILED
        } catch (_: SecurityException) {
            UnixTable.READ_FAILED
        }
        for (name in names) if (name.startsWith('/')) {
            checkpoint()
            result.addFiles(FileState.valueOf(JniSyscallBackend.statSvc(name).state.name))
        }
        return Snapshot(result.build().toByteArray())
    }

    internal fun relations(lines: Sequence<String>, names: List<String>): List<UnixRelation> {
        val matches = MutableList(names.size) { UnixRelation.NONE }
        val whitespace = Regex("\\s+")
        for ((index, line) in lines.drop(1).withIndex()) {
            checkpoint()
            if (index >= 8192 || line.length > 4096) throw IOException("Table budget")
            val path = line.trim().split(whitespace, limit = 9).getOrNull(7) ?: continue
            for ((i, name) in names.withIndex()) if (matches[i] == UnixRelation.NONE) {
                matches[i] = when {
                    path == name -> UnixRelation.EXACT
                    path == "@$name" -> UnixRelation.ABSTRACT
                    path.endsWith("/$name") -> UnixRelation.SUFFIX
                    else -> UnixRelation.NONE
                }
            }
        }
        return matches
    }
}
