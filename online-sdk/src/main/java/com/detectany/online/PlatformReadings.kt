package com.detectany.online

import android.content.Context
import android.content.pm.PackageManager
import com.detectany.core.nativeplatform.views.GuardViews

import com.detectany.core.nativeplatform.JniSyscallBackend
import com.detectany.core.nativeplatform.NativePlatform
import com.detectany.core.nativeplatform.PropJni
import com.detectany.core.nativeplatform.SystemPropertiesBridge
import com.detectany.core.nativeplatform.TriplePathExecutor
import com.detectany.protocol.ObservationV4.*
import com.detectany.core.nativeplatform.PathState
import com.detectany.core.nativeplatform.StatOutcome
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import com.detectany.sdk.InstrumentTargets.EndpointReader

/** Readers are scoped to one approved round. Existing hosts keep their previous package mode. */
internal class PlatformReadings(
    private val tier: OnlineSdk.Tier,
    private val stat: (String) -> Int = { path ->
        NativePlatform.ensureLoaded()
        pathCode(TriplePathExecutor(JniSyscallBackend).probe(path))
    },
    private val properties: () -> Map<String, String> = { SystemPropertiesBridge().list() },
    private val direct: (String) -> String? = { PropJni.propGet(it) },
    private val directory: () -> Array<File>? = { File("/dev/__properties__").listFiles() },
    private val certificate: (() -> ByteArray)? = null,
    private val code: (() -> Long)? = null,
    private val tracer: (() -> Long)? = null,
    private val model: (() -> String)? = null,
    private val mounts: MountReadings? = null,
    private val systemStore: (() -> java.security.KeyStore)? = null,
    private val endpoints: (() -> Reading)? = null,
    private val runtime: (() -> Reading)? = null,
    private val behavior: (() -> Reading)? = null,
    private val environment: ((() -> Unit) -> Reading)? = null,
    private val mapping: MappingReadings? = null,
    private val context: Context? = null,
    private val packages: PackageReadings? = null,
    private val fixedPackages: (() -> PackageReadings?)? = null,
    private val visible: VisibleReadings? = null,
    private val foreground: ForegroundReadings? = null,
    private val display: ((Reading) -> Reading)? = null,
    private val declarations: (() -> ByteArray)? = null,
    private val proof: ((ByteArray) -> AttestationSource)? = null,
    private val wholeApk: Boolean = false,
) : CandidateSession.Source {
    constructor(tier: OnlineSdk.Tier, app: Context, window: ForegroundReadings? = null,
                endpoint: EndpointReader? = null, active: () -> Boolean = { false },
                inventory: Boolean = false) : this(tier,
        context = app,
        wholeApk = app.resources.getBoolean(R.bool.shark_measure_apk),
        visible = if (inventory && tier != OnlineSdk.Tier.L1) visibleReadings(app,active) else null,
        fixedPackages = {
            if (app.resources.getBoolean(R.bool.shark_fixed_packages)) PackageReadings(FixedPackages.read(),app)
            else null
        },
        foreground = window, display = { displaySnapshot(app,it) },
        declarations = HardwareProof::currentDeclarations, proof = { AttestationClient(it) },
        certificate = { GuardViews.signingCertificate(app) },
        code = { GuardViews.computeDexCrc(app) }, tracer = GuardViews::readTracerPid,
        model = { android.os.Build.MODEL }, mounts = MountReadings(),
        systemStore = { java.security.KeyStore.getInstance("AndroidCAStore").apply { load(null) } },
        endpoints = { EndpointReadings(android.os.Build.VERSION.SDK_INT).read() },
        runtime = { integrityReading(app) }, behavior = { behaviorReading() },
        environment = { EnvironmentReadings(it).read(app) },
        mapping = MappingReadings(installation = {
            app.applicationInfo.let { it.sourceDir to it.splitSourceDirs }
        }, endpoint = endpoint, permitted = { active() && window?.endpointAllowed() == true }))

    private val closed = AtomicBoolean()
    private val listReader by lazy {
        try {
            Result.success(packages ?: fixedPackages?.invoke())
        } catch (e: IOException) {
            Result.failure(e)
        }
    }
    private var pendingInput: Reading? = null

    private fun checkpoint() {
        if (closed.get() || Thread.currentThread().isInterrupted) throw IOException("Stopped")
    }

    override fun capture(level: Int, frame: com.detectany.next.NextFrame.Frame, active: () -> Boolean):
            com.detectany.sources.SourceFrame.Packet {
        checkpoint()
        require(level == tier.ordinal + 1 && level in 2..3)
        require(frame.readings.getValue(Field.POSTURE).state == State.UNCONFIGURED)
        val base = com.detectany.next.NextFrame.Frame(frame.readings - Field.POSTURE, frame.matchedPort, frame.timing)
        return com.detectany.sources.radio.AndroidPosture.capture(checkNotNull(context),level,
            { !closed.get() && active() },base,
            { com.detectany.core.nativeplatform.ProcSelfReads.argv0() },
            { com.detectany.core.nativeplatform.views.DeviceViews.instrumentationName() })
    }

    override fun readMapping(): MappingSample {
        checkpoint()
        if (tier == OnlineSdk.Tier.L1) throw IOException("Outside plan")
        return mapping?.sample(::checkpoint) ?: MappingSample(Reading(State.UNCONFIGURED,emptyList()),null)
    }

    override fun read(field: Field): Reading {
        checkpoint()
        if (field.firstTier > tier.ordinal + 1) throw IOException("Outside plan")
        return when (field) {
            Field.PATH -> paths()
            Field.PROPERTY -> values()
            Field.PROPERTY_AREA -> areas()
            Field.DEVICE -> measurement("model") { model?.invoke()?.toByteArray() }
            Field.MOUNT -> mounts?.read(::checkpoint) ?: Reading(State.UNAVAILABLE, emptyList())
            Field.CERTIFICATE -> systemCertificates(systemStore, ::checkpoint)
            Field.ENDPOINT -> endpoints?.invoke() ?: Reading(State.UNCONFIGURED, emptyList())
            Field.RUNTIME -> runtime?.invoke() ?: Reading(State.UNCONFIGURED, emptyList())
            Field.BEHAVIOR -> behavior?.invoke() ?: Reading(State.UNCONFIGURED, emptyList())
            Field.ENVIRONMENT -> environment?.invoke(::checkpoint) ?: Reading(State.UNCONFIGURED, emptyList())
            Field.MAPPING -> readMapping().reading
            Field.POSTURE -> Reading(State.UNCONFIGURED,emptyList())
            Field.APPLICATION -> visible?.applications(::checkpoint) ?: listReader.getOrThrow()?.applications(::checkpoint)
                ?: Reading(State.UNCONFIGURED,emptyList())
            Field.SERVICE -> visible?.services(::checkpoint) ?: listReader.getOrThrow()?.services(::checkpoint)
                ?: Reading(State.UNCONFIGURED,emptyList())
            Field.DISPLAY -> {
                val window = foreground?.finish()
                pendingInput = window?.second
                val panel = window?.first ?: Reading(State.UNCONFIGURED,emptyList())
                display?.invoke(panel) ?: panel
            }
            Field.INPUT -> pendingInput?.also { pendingInput = null } ?: Reading(State.UNCONFIGURED,emptyList())
            Field.CLAIM -> {
                val raw = declarations?.invoke() ?: return Reading(State.UNCONFIGURED,emptyList())
                if (raw.size != 6) throw IOException("Declaration size")
                val values = java.nio.ByteBuffer.wrap(raw)
                Reading(State.COMPLETE,listOf(Row("lock",values.get().toString().toByteArray()),
                    Row("patch",values.int.toString().toByteArray()), Row("launch",values.get().toString().toByteArray())))
            }
            Field.SIGNING -> measurement("signer") { certificate?.invoke() }
            Field.CODE -> if (wholeApk) measurement("apk-sha256") {
                val info = context?.applicationInfo ?: return@measurement null
                try {
                    installedApkDigest(File(info.sourceDir), !info.splitSourceDirs.isNullOrEmpty(), ::checkpoint)
                } catch (_: SecurityException) {
                    null
                } catch (e: IOException) {
                    checkpoint()
                    null
                }
            } else measurement("dex-crc32") {
                code?.invoke()?.takeIf { it in 0..0xffffffffL }?.toString()?.toByteArray()
            }
            Field.TRACE -> measurement("tracer") {
                tracer?.invoke()?.takeIf { it in 0..Int.MAX_VALUE.toLong() }?.toString()?.toByteArray()
            }
            else -> Reading(State.UNCONFIGURED, emptyList())
        }
    }

    override fun attest(challenge: ByteArray): Reading {
        checkpoint()
        if (tier != OnlineSdk.Tier.L3 || challenge.size != 32) throw IOException("Outside plan")
        val source = proof?.invoke(challenge) ?: return Reading(State.UNCONFIGURED,emptyList())
        val result = source.use { it.attest() }
        checkpoint()
        if (result == null || result.chain.isEmpty()) return Reading(State.UNAVAILABLE,emptyList())
        if (!challenge.contentEquals(result.challenge) || result.chain.size > Field.ATTESTATION.maxRows)
            throw com.detectany.protocol.Contract.Rejection(com.detectany.protocol.Contract.Error.BINDING)
        return Reading(State.COMPLETE,result.chain.mapIndexed { index, cert -> Row("chain:$index",cert.encoded) })
    }

    private fun measurement(name: String, read: () -> ByteArray?): Reading {
        val value = try {
            read()
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (cancelled: java.util.concurrent.CancellationException) {
            throw cancelled
        } catch (_: IllegalStateException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: UnsatisfiedLinkError) {
            null
        }
        return if (value == null || value.isEmpty()) Reading(State.UNAVAILABLE, emptyList())
            else Reading(State.COMPLETE, listOf(Row(name, value)))
    }

    private fun paths(): Reading {
        var limited = false
        val rows = PathInputs.read(tier == OnlineSdk.Tier.L1).map { path ->
            checkpoint()
            val state = try {
                stat(path)
            } catch (_: SecurityException) {
                1
            } catch (_: IOException) {
                0
            }
            if (state < 2) limited = true
            Row(path, state.toString().toByteArray())
        }
        return Reading(if (limited) State.PARTIAL else State.COMPLETE, rows)
    }

    private fun values(): Reading {
        val keys = PropertyInputs.names()
        val quick = tier == OnlineSdk.Tier.L1
        val snapshot = if (quick) buildMap {
            for (name in keys) {
                checkpoint()
                direct(name)?.let { put(name,it) }
            }
        } else properties()
        if (!quick && snapshot.isEmpty()) return Reading(State.UNAVAILABLE, emptyList())
        if (snapshot.size > Field.PROPERTY.maxRows) throw IOException("Property budget")
        val rows = ArrayList<Row>()
        for ((name, value) in snapshot) {
            checkpoint()
            rows.add(Row("p:" + name, value.toByteArray()))
        }
        // Preserve the independent platform recheck. No filtering by target or attribute value.
        for (name in keys.drop(5) + keys.first()) {
            checkpoint()
            if (name != keys.first() && name in snapshot) continue
            val value = direct(name) ?: continue
            if (rows.size == Field.PROPERTY.maxRows) throw IOException("Property budget")
            rows.add(Row("d:" + name, value.toByteArray()))
        }
        return if (rows.isEmpty()) Reading(State.UNAVAILABLE,emptyList()) else Reading(State.COMPLETE, rows)
    }

    private fun areas(): Reading {
        val files = directory() ?: return Reading(State.UNAVAILABLE, emptyList())
        if (files.size > Field.PROPERTY_AREA.maxRows) throw IOException("Directory budget")
        val rows = files.map { file ->
            checkpoint()
            val flags = (if (!file.canRead()) 1 else 0) or (if (file.length() == 0L) 2 else 0)
            Row(file.name, flags.toString().toByteArray())
        }
        return Reading(State.COMPLETE, rows)
    }

    override fun close() {
        closed.set(true)
        foreground?.close()
        pendingInput = null
    }

}

private fun pathCode(diff: TriplePathExecutor.TripleDiff): Int {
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
