package com.detectany.app

import com.detectany.collectors.virtualenv.VirtualEnvCollector
import com.detectany.collectors.virtualenv.VirtualObservation
import com.detectany.collectors.behaviorcheck.BehaviorCheckCollector
import com.detectany.collectors.behaviorcheck.PostureObservation
import com.detectany.collectors.screenshare.ScreenShareCollector
import com.detectany.collectors.screenshare.ScreenObservation
import com.detectany.core.model.*
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.engine.PlatformAdmission
import com.detectany.engine.PlatformStrategy
import com.detectany.protocol.platformtrial.*
import com.detectany.protocol.platformtrial.Location as PanelLocation
import com.detectany.selfguard.SelfGuardService

/** Test source set only. No general evidence export and no real proof adapter. */
internal class PlatformTrial {
    private val proxyOrder = listOf("HTTP", "HTTPS", "SOCKS", "DEFAULT", "LINK", "PAC", "GLOBAL")
    private lateinit var virtual: ObservedRound<VirtualObservation>
    private lateinit var posture: ObservedRound<PostureObservation>
    private lateinit var screen: ObservedRound<ScreenObservation>

    fun observe(source: Collector): Collector = when (source) {
        is VirtualEnvCollector -> {
            check(!::virtual.isInitialized)
            source.observeOnce().also { virtual = it }
        }
        is BehaviorCheckCollector -> {
            check(!::posture.isInitialized)
            source.observeOnce().also { posture = it }
        }
        is ScreenShareCollector -> {
            check(!::screen.isInitialized)
            source.observeOnce().also { screen = it }
        }
        else -> source
    }

    private fun reading(value: Boolean?) = when (value) {
        true -> Reading.READING_YES
        false -> Reading.READING_NO
        null -> Reading.READING_UNKNOWN
    }

    private fun encode(v: VirtualObservation): ByteArray = VirtualSample.newBuilder()
        .setVersion(1)
        .setBuilds(v.builds)
        .setQemu(v.qemu)
        .setCuttlefish(v.cuttlefish)
        .setAvd(v.avd)
        .setHardware(v.hardware)
        .setArm(v.arm)
        .setX86(v.x86)
        .setSensors(v.sensors)
        .setGoldfish(v.goldfish)
        .setAccel(v.accel)
        .setGyro(v.gyro)
        .setTelephony(v.telephony)
        .setSamples(v.samples)
        .setSpanMs(v.spanMs.also { require(it in 0L..60_000L) }.toInt())
        .setConstant(v.constant)
        .setProfile(Profile.valueOf("PROFILE_" + v.userType.name))
        .setBasis(Basis.valueOf("BASIS_" + v.basis.name))
        .setVisiblePlusOne(v.visible?.plus(1) ?: 0)
        .setMissing(reading(v.missing))
        .setMismatch(reading(v.mismatch))
        .setPath(reading(v.path))
        .setRenderer(v.gl != null)
        .setGl(v.gl ?: 0)
        .build().toByteArray().also { check(it.size <= 512) }

    private fun encode(v: PostureObservation): ByteArray = PostureSample.newBuilder()
        .setVersion(1)
        .setVpn(reading(v.vpn))
        .setAlwaysOn(reading(v.alwaysOn))
        .setProxies(v.sources.fold(0) { bits, source ->
            val index = proxyOrder.indexOf(source)
            check(index >= 0)
            bits or (1 shl index)
        })
        .setIncomplete(v.incomplete)
        .setSettingsUnavailable(v.settingsUnavailable)
        .addAllServices(v.services.also { require(it.size <= 64) })
        .setInstrumentationThread(v.instrumentationThread)
        .setArgv(v.argv)
        .setCustomClass(v.customClass)
        .setTelephony(reading(v.telephony))
        .setModems(v.modems)
        .setLoaded(v.loaded)
        .setAbsent(v.absent)
        .setSimBlank(v.simBlank)
        .setNetworkBlank(v.networkBlank)
        .setOperatorBlank(v.operatorBlank)
        .setCountriesDiffer(v.countriesDiffer)
        .setZoneDiffers(reading(v.zoneDiffers))
        .setLocaleDiffers(reading(v.localeDiffers))
        .setPresent(reading(v.present))
        .setLevelPlusOne(v.level?.plus(1) ?: 0)
        .setZeroVoltage(v.zeroVoltage)
        .setZeroTemperature(v.zeroTemperature)
        .setEmptySupply(reading(v.emptySupply))
        .build().toByteArray().also { check(it.size <= 512) }

    private fun encode(v: ScreenObservation): ByteArray = ScreenSample.newBuilder()
        .setVersion(1)
        .setRecording(Recording.valueOf("RECORDING_" + checkNotNull(v["screen.recording"])))
        .setDisplay(Access.valueOf("ACCESS_" + checkNotNull(v["screen.display"])))
        .setRoute(Route.valueOf("ROUTE_" + checkNotNull(v["screen.route"])))
        .setLocation(PanelLocation.valueOf("LOCATION_" + (v["screen.location"] ?: "UNKNOWN")))
        .setAssociation(Association.valueOf("ASSOCIATION_" + (v["screen.association"] ?: "UNKNOWN")))
        .setSelfTool(v["screen.selfTool"]?.toBooleanStrict() ?: false)
        .setInput(Input.valueOf("INPUT_" + checkNotNull(v["screen.input"])))
        .setPointer(Pointer.valueOf("POINTER_" + checkNotNull(v["screen.pointer"])))
        .setEndpoint(Access.valueOf("ACCESS_" + checkNotNull(v["screen.endpoint"])))
        .setEndpoints(v["screen.endpoints"]?.toInt() ?: 0)
        .setApps(Apps.valueOf("APPS_" + when (checkNotNull(v["screen.apps"])) {
            "NOT_CONFIGURED" -> "NOT_CONFIGURED"
            "UNAVAILABLE" -> "UNAVAILABLE"
            else -> "CONFIGURED"
        }))
        .addAllServices(v.services.also { require(it.size <= 64) }.map { Service.valueOf("SERVICE_" + it) })
        .setTouchUnavailable(v["screen.touch"] == "UNAVAILABLE")
        .setTotal(v.total)
        .setDirect(v.direct)
        .setPartial(v.partial)
        .setAccessibility(v.accessibility)
        .setVirtual(v.virtual)
        .setSynthetic(v.synthetic)
        .setDebugUnavailable(v["screen.debug"] == "UNAVAILABLE")
        .setDeveloper(reading(v["developerModeEnabled"]?.toBooleanStrictOrNull()))
        .setUsb(reading(v["adbEnabled"]?.toBooleanStrictOrNull()))
        .setWireless(reading(v["wirelessDebuggingEnabled"]?.toBooleanStrictOrNull()))
        .setDebuggable(reading(v["appDebuggable"]?.toBooleanStrictOrNull()))
        .setAttached(reading(v["debuggerAttached"]?.toBooleanStrictOrNull()))
        .setHistory(History.valueOf("HISTORY_" + (v["screen.displayEvents"] ?: "OFF")))
        .setAdded(v["screen.displayAdded"]?.toInt() ?: 0)
        .setRemoved(v["screen.displayRemoved"]?.toInt() ?: 0)
        .setChanged(v["screen.displayChanged"]?.toInt() ?: 0)
        .build().toByteArray().also { check(it.size <= 512) }

    internal fun encode(v: SelfGuardService.Inspection): ByteArray = GuardSample.newBuilder()
        .setVersion(1)
        .setSignature(Baseline.valueOf("BASELINE_" + v.signature.name))
        .setDex(Baseline.valueOf("BASELINE_" + v.dex.name))
        .setTraced(reading(v.traced.takeIf { v.traceReadable }))
        .build().toByteArray().also { check(it.size <= 512) }

    private val serviceDomains = mutableMapOf<String, String>()

    fun originalDomains(domains: Map<String, Int>) = domains.mapKeys { serviceDomains[it.key] ?: it.key }

    fun compare(
        rows: List<CollectorResult>, guard: SelfGuardService.Inspection, extra: List<Finding>,
        full: SdkSnapshots? = null,
    ) {
        val env = checkNotNull(virtual.observation)
        val behavior = checkNotNull(posture.observation)
        val channels = checkNotNull(screen.observation)
        fun verify(id: CollectorId, replay: PlatformStrategy.Result) {
            val original = rows.single { it.collector == id }
            check(original.status.name == replay.status.name)
            compareMatches(id, original.findings, replay.matches)
        }
        val hardware = PlatformAdmission.virtual(encode(env).also { full?.add(Slot.VIRTUAL, it) })
        val settingsBytes = encode(behavior)
        val settings = PlatformAdmission.posture(settingsBytes)
        val displays = PlatformAdmission.screen(encode(channels).also { full?.add(Slot.SCREEN, it) })
        if (full != null) {
            val packages = settings.services.indices.map(behavior::localPackage)
            val domains = packages.map { it.substringAfterLast('.') }
            val groups = domains.map { domain ->
                val group = domains.indexOf(domain) + 1
                serviceDomains["service.$group"] = domain
                group
            }
            full.add(Slot.POSTURE, settingsBytes, packages.map { packages.indexOf(it) + 1 }, groups, emptyList())
        }
        verify(virtual.id, PlatformStrategy.virtual(hardware))
        verify(posture.id, PlatformStrategy.posture(settings))
        verify(screen.id, PlatformStrategy.screen(displays))
        compareGuard(guard, extra, full)
    }

    fun compareGuard(guard: SelfGuardService.Inspection, extra: List<Finding>, full: SdkSnapshots? = null) {
        val facts = PlatformAdmission.guard(encode(guard).also { full?.add(Slot.GUARD, it) })
        val replay = PlatformStrategy.guard(facts)
        val observed = setOf(SelfGuardService.Baseline.EQUAL, SelfGuardService.Baseline.DIFFERENT)
        val complete = guard.traceReadable && guard.signature in observed && guard.dex in observed
        check((replay.status == PlatformStrategy.Status.OK) == complete)
        compareMatches(CollectorId.C7_CODE_INTEGRITY, extra, replay.matches)
    }

    private fun compareMatches(id: CollectorId, rows: List<Finding>, matches: List<PlatformStrategy.Match>) {
        check(rows.size == matches.size)
        matches.forEachIndexed { index, match ->
            val original = rows[index]
            val suffix = when (match.id) {
                "automation.known", "automation.unknown" -> checkNotNull(posture.observation).localPackage(match.slot - 1)
                "screenshare.remote_desktop" -> checkNotNull(screen.observation).localAlias(match.slot - 1)
                else -> null
            }
            val framework = when (match.id) {
                "automation.known" -> suffix?.substringAfterLast('.')
                "screenshare.remote_desktop" -> suffix
                else -> match.framework
            }
            check(original.collector == id && original.ruleId == match.id + (suffix?.let { ".$it" } ?: "") &&
                original.confidence.name == match.grade && original.category.name == match.category &&
                original.framework == framework) { "Platform finding differs at index $index" }
        }
    }
}
