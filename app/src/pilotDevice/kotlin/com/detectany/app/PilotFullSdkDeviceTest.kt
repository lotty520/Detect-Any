package com.detectany.app

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.data.signature.BundledSignatureDb
import com.detectany.data.signature.LocalAppLists
import com.detectany.engine.AcceptedFacts
import com.detectany.engine.FullBatch.Source
import com.detectany.engine.FullIngress
import com.detectany.engine.FullStrategy
import com.detectany.engine.SummaryFormatter
import com.detectany.protocol.AndroidFullV1
import com.detectany.protocol.Wire
import com.detectany.engine.RuntimeAdmission
import com.detectany.engine.RuntimeFacts
import com.detectany.protocol.v1.*
import com.detectany.sdk.AndroidFullReaders
import com.detectany.sdk.LocalAppTargets
import com.detectany.sdk.LocalServiceTargets
import com.detectany.fixtures.publicVirtualTable
import com.detectany.engine.PlatformAdmission
import com.detectany.engine.PlatformFacts
import com.detectany.fixtures.publicScreenSession
import com.detectany.sdk.FullCollectorSdk
import androidx.test.core.app.ActivityScenario
import android.view.MotionEvent
import com.detectany.sdk.InstrumentTargets
import com.detectany.fixtures.publicInstrumentTable
import com.detectany.collectors.instrumentprobe.InstrumentProbeCollector
import com.detectany.engine.AppAdmission
import com.detectany.engine.AppFacts
import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import java.util.concurrent.atomic.AtomicInteger
import com.detectany.sdk.MountMemoryTargets
import com.detectany.core.nativeplatform.views.readSystemCertificates
import com.detectany.data.signature.SystemCaProfiles
import java.security.KeyStore
import com.detectany.sdk.FullCollectorSdk.Status
import com.google.protobuf.ByteString
import org.junit.Assert.*
import org.junit.Test
import java.security.SecureRandom

class PilotFullSdkDeviceTest {
    @Test fun nativePublicSnapshotAdmitsOnlyTheThreeInstalledReaders() = runSdk(false)

    @Test fun mountMemoryProfileHasFiveAdmittedReaders() = runSdk(true)

    @Test fun codeBehaviorProfileHasSevenAdmittedReaders() = runSdk(true, runtime = true)

    @Test fun nineOfflineReadersBindOnlyTheApprovedLocalApps() = runSdk(true, runtime = true, offline = true)

    @Test fun elevenOfflineReadersPreservePlatformCoverage() =
        runSdk(true, runtime = true, offline = true, platform = true)

    @Test fun twelveOfflineReadersLeaveOnlyGuardUnconfigured() =
        runSdk(true, runtime = true, offline = true, platform = true, screen = true)

    @Test fun allOfflineSourcesAdmitAndFormatWithActualCoverage() =
        runSdk(true, runtime = true, offline = true, platform = true, screen = true, guard = true)

    @Test fun screenObservationsEndWithTheHostSubscription() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val session = publicScreenSession(17)
        val readers = AndroidFullReaders.screen(context, session)
        assertThrows(IllegalArgumentException::class.java) { FullCollectorSdk(18, readers) }
        val random = SecureRandom()
        fun token(n: Int) = ByteString.copyFrom(ByteArray(n).also(random::nextBytes))
        FullCollectorSdk(17, readers).use { sdk ->
            fun sample(): PlatformFacts.Screen {
                val id = token(16)
                val grant = SessionGrant.newBuilder().setPlan(AndroidFullV1.plan(17))
                    .setScanId(token(16)).setSessionId(token(16)).setChallenge(token(32))
                    .setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(10000)
                    .addAllItems(AndroidFullV1.ITEMS).build()
                val frame = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
                    .setStatus(SessionStatus.GRANTED).setGrant(grant).build().toByteArray()
                val bytes = checkNotNull(sdk.collect(id, grant, frame, 1).request).toByteArray()
                val block = Wire.fullBlocks(bytes, id, grant).getValue(AndroidFullV1.Slot.SCREEN.item.itemId)
                return PlatformAdmission.screen(Wire.boundSample(block.payload.toByteArray()).sample.toByteArray())
            }
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                var handle: AutoCloseable? = null
                try {
                    scenario.onActivity { activity ->
                        session.resume(activity)
                        session.resume(activity)
                        handle = session.registerRecording(activity) { it.run() }
                        val now = android.os.SystemClock.uptimeMillis()
                        val event = MotionEvent.obtain(now, now, MotionEvent.ACTION_DOWN, 0f, 0f, 0)
                        try { session.onMotionEvent(activity, event) } finally { event.recycle() }
                    }
                    // A locked device may stop the Activity immediately after launch.
                    InstrumentationRegistry.getInstrumentation().waitForIdleSync()
                    val started = scenario.state.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)
                    val observed = sample()
                    assertFalse(observed.touchUnavailable)
                    assertEquals(1, observed.total)
                    assertEquals(if (started) PlatformFacts.History.ACTIVE else PlatformFacts.History.WAITING,
                        observed.history)
                    InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                        putString("screenEvents", "started=$started history=${observed.history} recording=${observed.recording}")
                    })
                    if (Build.VERSION.SDK_INT < 35) assertEquals(PlatformFacts.Recording.UNSUPPORTED, observed.recording)
                    else assertNotEquals(PlatformFacts.Recording.UNKNOWN, observed.recording)
                } finally {
                    scenario.onActivity {
                        session.pause(it)
                        session.pause(it)
                        handle?.close()
                        handle?.close()
                    }
                }
                val detached = sample()
                assertTrue(detached.touchUnavailable)
                assertEquals(0, detached.total)
                assertEquals(PlatformFacts.Location.UNKNOWN, detached.location)
            }
        }
    }

    private fun runSdk(extended: Boolean, runtime: Boolean = false, offline: Boolean = false,
                       platform: Boolean = false, screen: Boolean = false, guard: Boolean = false) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val local = if (offline && "risk-apps.json" in requireNotNull(context.assets.list(""))) {
            val input = context.assets.open("risk-apps.json").bufferedReader().use { LocalAppLists.parse(it.readText()) }
            // Keep public v26 paths. Only the local C5, C11 and C12 comparisons receive private hints.
            if (platform) LocalAppLists(1, apps = input.apps, remoteDesktop = if (screen) input.remoteDesktop else emptyMap(),
                automationPackages = input.automationPackages,
                componentMarkers = input.componentMarkers, accessibilityAllowlist = input.accessibilityAllowlist)
            else LocalAppLists(1, apps = input.apps)
        } else LocalAppLists.EMPTY
        val calls = AtomicInteger()
        val entries = local.collectorEntries(BundledSignatureDb.db)
        val profile = FullTrial(local, Build.MODEL, Build.VERSION.SDK_INT <= 28).profile
        val random = SecureRandom()
        fun token(n: Int) = ByteString.copyFrom(ByteArray(n).also(random::nextBytes))
        val id = token(16)
        val grant = SessionGrant.newBuilder().setPlan(AndroidFullV1.plan(profile.configuration))
            .setScanId(token(16)).setSessionId(token(16)).setChallenge(token(32))
            .setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(10000)
            .addAllItems(AndroidFullV1.ITEMS).build()
        val frame = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
            .setStatus(SessionStatus.GRANTED).setGrant(grant).build().toByteArray()
        val files = entries.paths.map { it.path }
        val sockets = entries.sockets.map { it.name }
        val props = entries.properties.map { AndroidFullReaders.Predicate(it.keyPrefix, it.valueContains) }
        val client = if (extended) {
            val profiles = BundledSignatureDb.db.systemCas
            val names = profiles.map { it.framework }.sorted()
            val match = SystemCaProfiles(profiles)
            val certificates = MountMemoryTargets.CertificateReader {
                val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
                val ca = readSystemCertificates(store, match::match)
                MountMemoryTargets.Certificates(ca.complete, ca.profiles.map { names.indexOf(it) + 1 })
            }
            if (offline) {
                val apps = LocalAppTargets(profile.configuration, entries.apps.map {
                    LocalAppTargets.Target(it.packageNames, it.certPins, it.dexStrings)
                })
                val endpoint = InstrumentTargets.EndpointReader { budget ->
                    calls.incrementAndGet()
                    val (state, transport) = InstrumentProbeCollector(dbusBudgetMs = budget).endpointView(Build.VERSION.SDK_INT)
                    InstrumentTargets.Endpoint(Quality.valueOf("QUALITY_" + state),
                        Transport.valueOf("TRANSPORT_" + transport.name))
                }
                val instrument = publicInstrumentTable()
                assertThrows(IllegalArgumentException::class.java) {
                    AndroidFullReaders.v26Offline(profile.configuration, files, sockets, props, context,
                        extendedTable(), behaviorTable(), LocalAppTargets(if (profile.configuration == 1) 2 else 1,
                            emptyList()), instrument)
                }
                val extra = if (platform) {
                    val virtual = publicVirtualTable()
                    val wrong = if (profile.configuration == 1) 2 else 1
                    assertThrows(IllegalArgumentException::class.java) {
                        AndroidFullReaders.v26Offline(profile.configuration, files, sockets, props, context,
                            extendedTable(), behaviorTable(), apps, instrument, certificates, endpoint,
                            AndroidFullReaders.platform(context, virtual, LocalServiceTargets(wrong)))
                    }
                    val base = AndroidFullReaders.platform(context, virtual, LocalServiceTargets(profile.configuration,
                        local.automationPackages, local.componentMarkers, local.accessibilityAllowlist))
                    val readers = if (screen) base + AndroidFullReaders.screen(context,
                        publicScreenSession(profile.configuration, local.remoteDesktop.keys)) else base
                    if (guard) readers + AndroidFullReaders.guard(context) else readers
                } else emptyMap()
                AndroidFullReaders.v26Offline(profile.configuration, files, sockets, props, context,
                    extendedTable(), behaviorTable(), apps, instrument, certificates, endpoint, extra)
            } else if (runtime) AndroidFullReaders.v26WithCodeBehavior(profile.configuration, files, sockets, props,
                context, extendedTable(), behaviorTable(), certificates)
            else AndroidFullReaders.v26WithMountMemory(profile.configuration, files, sockets, props,
                context, extendedTable(), certificates)
        } else AndroidFullReaders.v26(profile.configuration, files, sockets, props)
        client.use { sdk ->
            val start = System.nanoTime()
            val result = sdk.collect(id, grant, frame, 1)
            val elapsed = (System.nanoTime() - start) / 1000L
            assertEquals(Status.OK, result.status)
            val bytes = checkNotNull(result.request).toByteArray()
            val batch = FullIngress.validate(bytes, id, grant, 1 + elapsed / 1000L, profile)
            val builtIn = mutableSetOf(Source.PATHS, Source.PROPERTIES, Source.ENDPOINTS)
            if (extended) builtIn.addAll(listOf(Source.MOUNTS, Source.MEMORY))
            if (runtime) {
                builtIn.addAll(listOf(Source.CODE, Source.BEHAVIOR))
                val blocks = Wire.fullBlocks(bytes, id, grant)
                fun sample(slot: AndroidFullV1.Slot) = Wire.boundSample(
                    blocks.getValue(slot.item.itemId).payload.toByteArray()).sample.toByteArray()
                val code = RuntimeAdmission.integrity(sample(AndroidFullV1.Slot.CODE))
                assertEquals(RuntimeFacts.CodeState.LOCATED, code.state)
                assertEquals(5, code.entries.size)
                assertTrue(code.entries.all { it == RuntimeFacts.Entry.EQUAL })
                assertTrue(code.slots.isNotEmpty())
                val behavior = RuntimeAdmission.behavior(sample(AndroidFullV1.Slot.BEHAVIOR))
                assertFalse(behavior.failed)
                assertEquals(3, behavior.comparisons.size)
                if (platform) {
                    builtIn.addAll(listOf(Source.VIRTUAL, Source.POSTURE))
                    val env = PlatformAdmission.virtual(sample(AndroidFullV1.Slot.VIRTUAL))
                    val device = PlatformAdmission.posture(sample(AndroidFullV1.Slot.POSTURE))
                    assertTrue(env.arm && env.sensors)
                    assertTrue(env.samples == 0 || env.samples in 16..24)
                    assertTrue(device.services.size <= 64)
                    InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                        putString("platformCoverage", "renderer=${env.renderer} sensors=${env.sensors} " +
                            "networkPartial=${device.incomplete} settingsUnavailable=${device.settingsUnavailable}")
                    })
                }
                if (guard) {
                    builtIn.add(Source.GUARD)
                    val data = sample(AndroidFullV1.Slot.GUARD)
                    assertEquals(8, data.size)
                    val facts = PlatformAdmission.guard(data)
                    assertEquals(PlatformFacts.Baseline.EQUAL, facts.signature)
                    assertEquals(PlatformFacts.Baseline.EQUAL, facts.dex)
                    assertEquals(PlatformFacts.Reading.NO, facts.traced)
                }
                if (screen) {
                    builtIn.add(Source.SCREEN)
                    val data = sample(AndroidFullV1.Slot.SCREEN)
                    assertTrue(data.size <= 512)
                    val screenFacts = PlatformAdmission.screen(data)
                    assertEquals(if (local.remoteDesktop.isEmpty()) PlatformFacts.Apps.NOT_CONFIGURED
                        else PlatformFacts.Apps.CONFIGURED, screenFacts.apps)
                    assertTrue(screenFacts.services.size <= 64)
                    assertTrue(screenFacts.touchUnavailable)
                    if (Build.VERSION.SDK_INT >= 29) assertEquals(PlatformFacts.Access.UNAVAILABLE, screenFacts.endpoint)
                    InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                        putString("screenCoverage", "apps=${screenFacts.apps} display=${screenFacts.display} " +
                            "input=${screenFacts.input} bytes=${data.size}")
                    })
                }
                if (offline) {
                    builtIn.addAll(listOf(Source.APPS, Source.INSTRUMENT))
                    val apps = AppAdmission.validate(sample(AndroidFullV1.Slot.APPS), profile.apps)
                    assertEquals(if (entries.apps.isEmpty()) AppFacts.State.UNCONFIGURED else AppFacts.State.COMPLETE,
                        apps.state)
                    assertEquals(entries.apps.size, apps.relations.size)
                    val process = RuntimeAdmission.instrument(sample(AndroidFullV1.Slot.INSTRUMENT))
                    assertFalse(process.failed)
                    assertEquals(6, process.quality.size)
                    assertEquals(RuntimeFacts.Quality.OK, process.quality[0])
                    assertEquals(1, calls.get())
                    assertNotEquals(RuntimeFacts.Quality.NOT_PLANNED, process.quality.last())
                    InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                        putString("offlineCoverage", "apps=${apps.state} endpoint=${process.quality.last()}")
                    })
                }
            }
            val expected = Source.values().toSet() - builtIn
            assertFalse(batch.unplanned)
            assertEquals(expected, batch.gaps.keys)
            assertTrue(batch.gaps.values.all { it == AcceptedFacts.Status.NOT_CONFIGURED })
            val assessment = FullStrategy.evaluate(batch)
            val decision = assessment.decision
            assertEquals(grant.itemsCount, assessment.complete + assessment.limited + assessment.incomplete)
            if (guard) {
                assertTrue(batch.gaps.isEmpty())
                val summary = SummaryFormatter().format(decision, SummaryFormatter.Access.BUSINESS_V1)
                assertEquals(decision.coverage, summary.coverage)
                assertEquals(decision.score, checkNotNull(summary.risk).score)
                val expectedCoverage = when {
                    assessment.incomplete > 0 -> AcceptedFacts.Coverage.INCOMPLETE
                    assessment.limited > 0 -> AcceptedFacts.Coverage.LIMITED
                    else -> AcceptedFacts.Coverage.COMPLETE
                }
                assertEquals(expectedCoverage, summary.coverage)
                if (Build.VERSION.SDK_INT >= 29) assertNotEquals(AcceptedFacts.Coverage.COMPLETE, summary.coverage)
                InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                    putString("guardCoverage", "complete=${assessment.complete} limited=${assessment.limited} " +
                        "incomplete=${assessment.incomplete} coverage=${summary.coverage}")
                })
            } else {
                assertEquals(AcceptedFacts.Coverage.INCOMPLETE, decision.coverage)
            }
            if (decision.coverage != AcceptedFacts.Coverage.COMPLETE) {
                assertTrue(decision.rating != com.detectany.engine.DecisionResult.Rating.LOW)
            }
            InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                putString("sdkNative", "bytes=${bytes.size} collectUs=$elapsed gaps=${batch.gaps.size}")
            })
        }
    }
}
