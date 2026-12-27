package com.detectany.pilot.collector

import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.protocol.AndroidFullV1
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.CollectionDecoder
import com.detectany.sdk.QuickCollectorSdk
import com.detectany.fixtures.publicReaderTable
import com.detectany.fixtures.publicVirtualTable
import com.detectany.fixtures.publicScreenSession
import com.detectany.protocol.platformtrial.Apps
import com.detectany.protocol.platformtrial.History
import com.detectany.protocol.platformtrial.Recording
import com.detectany.protocol.platformtrial.Access
import com.detectany.sdk.LocalServiceTargets
import com.detectany.protocol.platformtrial.Baseline
import com.detectany.protocol.platformtrial.Reading
import com.detectany.fixtures.publicInstrumentTable
import com.detectany.sdk.LocalAppTargets
import com.detectany.sdk.InstrumentTargets
import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.protocol.apptrial.AppRelation
import com.detectany.protocol.apptrial.AppState
import com.detectany.fixtures.publicBehaviorTable
import com.detectany.protocol.runtimetrial.CodeState
import com.detectany.protocol.runtimetrial.Entry
import com.detectany.protocol.runtimetrial.Abi
import com.detectany.protocol.mounttrial.CaState
import com.detectany.protocol.memorytrial.Visibility
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.Wire
import com.detectany.protocol.endpointtrial.UnixTable
import com.detectany.protocol.v1.*
import com.detectany.sdk.AndroidFullReaders
import com.detectany.sdk.FullCollectorSdk.Status
import com.google.protobuf.ByteString
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.security.SecureRandom

class FullScanDeviceTest {
    @Test fun javaHostRunsActualReadersWithoutAppEngine() {
        val harness = InstrumentationRegistry.getInstrumentation()
        assertEquals("com.detectany.pilot.collector", harness.targetContext.packageName)
        val db = JSONObject(harness.context.assets.open("bundled.json").bufferedReader().use { it.readText() })
        assertEquals(26, db.getInt("version"))
        fun rows(name: String) = db.getJSONArray(name).let { a -> List(a.length()) { a.getJSONObject(it) } }
        val paths = rows("paths").map { it.getString("path") }.toMutableList()
        val sockets = rows("sockets").map { it.getString("name") }
        val properties = rows("properties").map {
            AndroidFullReaders.Predicate(it.getString("keyPrefix"), if (it.has("valueContains")) it.getString("valueContains") else null)
        }
        val random = SecureRandom()
        fun token(n: Int) = ByteString.copyFrom(ByteArray(n).also(random::nextBytes))
        val targets = publicReaderTable(db.getJSONObject("mountPair").getString("source"),
            rows("paths").single { it.getString("id") == "path.debug_ramdisk.magisk" }.getString("framework"),
            rows("filesystems").single().getString("fsName"), rows("deviceBaselines").associate { row ->
                val devices = row.getJSONObject("stDev")
                row.getString("model") to listOf("/dev", "/proc", "/sys").map { devices.getLong(it) }
            })
        val inputs = rows("supercalls")
        require(inputs.size == 3)
        fun input(family: String) = inputs.single { it.getString("family") == family }
        fun JSONObject.number(field: String) = getString(field).toLong(16)
        val first = input("ksu_reboot")
        val second = input("apatch_supercall")
        val behavior = publicBehaviorTable(first.number("magic1Hex"), first.number("magic2Hex"),
            second.number("helloCmdHex"), second.number("helloMagicHex"),
            input("ksu_prctl").number("magic1Hex"), second.getString("superkey"))
        // Only the sample's own package is queried. No installed-app inventory is needed.
        val self = LocalAppTargets.Target(listOf(harness.targetContext.packageName))
        val apps = LocalAppTargets(47, listOf(self))
        val instrument = publicInstrumentTable()
        fun authorize(id: ByteString): Pair<SessionGrant, ByteArray> {
            val grant = SessionGrant.newBuilder().setPlan(AndroidFullV1.plan(47))
                .setScanId(token(16)).setSessionId(token(16)).setChallenge(token(32))
                .setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(10000)
                .addAllItems(AndroidFullV1.ITEMS.reversed()).build()
            val frame = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
                .setGrant(grant).setStatus(SessionStatus.GRANTED).build().toByteArray()
            return grant to frame
        }
        val original = paths.toList()
        val screen = publicScreenSession(47, setOf(harness.targetContext.packageName))
        val platform = AndroidFullReaders.platform(harness.targetContext, publicVirtualTable(), LocalServiceTargets(47)) +
            AndroidFullReaders.screen(harness.targetContext, screen) + AndroidFullReaders.guard(harness.targetContext)
        assertEquals(android.content.pm.PackageManager.PERMISSION_DENIED,
            harness.targetContext.checkSelfPermission(android.Manifest.permission.ACCESS_NETWORK_STATE))
        FullScan(47, paths, sockets, properties, harness.targetContext, targets, behavior,
            apps, instrument, platform).use { scan ->
            val count = paths.size
            paths.clear()
            repeat(2) {
                val id = token(16)
                val (grant, frame) = authorize(id)
                val start = System.nanoTime()
                val result = scan.collect(id, grant, frame, 1)
                val elapsed = (System.nanoTime() - start) / 1000L
                assertEquals(Status.OK, result.status)
                val request = checkNotNull(result.request)
                val blocks = Wire.fullBlocks(request.toByteArray(), id, grant)
                assertEquals(grant.itemsCount, blocks.size)
                for (slot in Slot.values()) {
                    val block = blocks.getValue(slot.item.itemId)
                    assertEquals(ExecutionStatus.OK, block.status)
                    val data = Wire.boundSample(block.payload.toByteArray())
                    assertEquals(grant.scanId, data.scanId)
                    assertEquals(slot.item.itemId, data.itemId)
                    val sample = data.sample.toByteArray()
                    when (slot) {
                        Slot.PATHS -> assertEquals(count, Wire.fullPaths(sample).states.size())
                        Slot.PROPERTIES -> {
                            val props = Wire.fullProperties(sample)
                            assertEquals(properties.size, props.predicatesCount)
                            assertEquals(6, props.pairsCount)
                        }
                        Slot.ENDPOINTS -> {
                            val endpoints = Wire.endpointTrial(sample)
                            assertEquals(sockets.count { it.startsWith('/') }, endpoints.filesCount)
                            if (android.os.Build.VERSION.SDK_INT >= 29) assertEquals(UnixTable.RESTRICTED, endpoints.table)
                        }
                        Slot.MOUNTS -> {
                            val layout = Wire.mountLayout(sample)
                            assertEquals(CaState.CA_INCOMPLETE, layout.round.caState)
                            assertEquals(layout.overlaysCount, data.groupsCount)
                            assertEquals(layout.overlaysCount, data.sharedCount)
                            assertTrue(layout.round.sample.count > 0)
                        }
                        Slot.MEMORY -> {
                            val memory = Wire.memoryTrial(sample)
                            assertNotEquals(Visibility.FAILED, memory.visibility)
                            assertTrue(memory.mappings > 0 && memory.loaders > 0)
                            if (memory.visibility != Visibility.UNAVAILABLE) assertTrue(memory.reviewed)
                        }
                        Slot.CODE -> {
                            val code = Wire.integrityTrial(sample)
                            assertEquals(CodeState.CODESTATE_LOCATED, code.state)
                            assertEquals(5, code.entriesCount)
                            assertTrue(code.entriesList.all { it == Entry.ENTRY_EQUAL })
                            assertTrue(code.relocations && code.slotsCount in 1..64)
                        }
                        Slot.BEHAVIOR -> {
                            val facts = Wire.behaviorTrial(sample)
                            assertFalse(facts.failed)
                            assertEquals(if (android.os.Process.is64Bit()) Abi.ABI_ARM64 else Abi.ABI_ARM32, facts.abi)
                            assertEquals(3, facts.comparisonsCount)
                            assertTrue(facts.labelsCount in setOf(0, 3))
                        }
                        Slot.APPS -> {
                            val app = Wire.appTrial(sample)
                            assertEquals(AppState.COMPLETE, app.state)
                            assertTrue(app.relationsCount == 1 && app.getRelations(0) == AppRelation.VISIBLE)
                        }
                        Slot.INSTRUMENT -> {
                            val facts = Wire.instrumentTrial(sample)
                            assertFalse(facts.failed)
                            assertEquals(6, facts.qualityCount)
                            assertEquals(Quality.QUALITY_OK, facts.getQuality(0))
                            assertEquals(Quality.QUALITY_UNAVAILABLE, facts.getQuality(5))
                            assertEquals(Transport.TRANSPORT_NONE, facts.transport)
                        }
                        Slot.VIRTUAL -> {
                            val env = Wire.virtualTrial(sample)
                            assertTrue(env.arm)
                            assertTrue(env.sensors)
                            assertTrue(env.samples == 0 || (env.samples in 16..24 && env.spanMs >= 100))
                            assertTrue(env.renderer || env.gl == 0)
                        }
                        Slot.POSTURE -> {
                            val posture = Wire.postureTrial(sample)
                            assertTrue(posture.incomplete)
                            assertEquals(Reading.READING_UNKNOWN, posture.vpn)
                            assertEquals(posture.servicesCount, data.groupsCount)
                            assertEquals(data.groupsCount, data.domainsCount)
                            assertTrue(posture.absent + posture.loaded <= posture.modems)
                        }
                        Slot.SCREEN -> {
                            val view = Wire.screenTrial(sample)
                            assertTrue(sample.size <= 512)
                            assertEquals(Apps.APPS_CONFIGURED, view.apps)
                            assertEquals(1, view.servicesCount)
                            assertEquals(History.HISTORY_OFF, view.history)
                            assertTrue(view.touchUnavailable)
                            assertEquals(0, view.total)
                            val api = android.os.Build.VERSION.SDK_INT
                            assertEquals(if (api >= 35) Recording.RECORDING_UNKNOWN
                                else Recording.RECORDING_UNSUPPORTED, view.recording)
                            if (api >= 29) assertEquals(Access.ACCESS_UNAVAILABLE, view.endpoint)
                        }
                        Slot.GUARD -> {
                            assertEquals(8, sample.size)
                            val guard = Wire.guardTrial(sample)
                            assertEquals(Baseline.BASELINE_EQUAL, guard.signature)
                            assertEquals(Baseline.BASELINE_EQUAL, guard.dex)
                            assertEquals(Reading.READING_NO, guard.traced)
                            assertEquals(0, data.groupsCount + data.domainsCount + data.sharedCount)
                        }
                    }
                }
                assertEquals(Status.DUPLICATE, scan.collect(id, grant, frame, 1).status)
                harness.sendStatus(0, android.os.Bundle().apply {
                    putString("sdkFull", "bytes=${request.size()} collectUs=$elapsed sources=${blocks.size}")
                })
            }
            val local = scan.collectLocal()
            assertEquals(Status.OK, local.status)
            val fullFrame = checkNotNull(local.envelope)
            val parsed = CollectionDecoder.decode(fullFrame.toByteArray(), 47)
            assertEquals(AndroidFullV1.ITEMS.size, local.planned)
            assertEquals(parsed.samples.size, local.payloads)
            assertEquals(AndroidFullV1.plan(47), parsed.envelope.plan)
            harness.sendStatus(0, android.os.Bundle().apply {
                putString("localFull", "bytes=${fullFrame.size()} collectUs=${local.collectUs} payloads=${local.payloads}")
            })
        }
        val quickTargets = properties.filterNot { it.prefix.startsWith("init.svc.") }
        QuickCollectorSdk.v26(original.takeLast(4), quickTargets.map { it.prefix },
            quickTargets.mapNotNull { it.contains }.single()).use { sdk ->
            val ids = mutableSetOf<ByteString>()
            repeat(2) {
                val local = sdk.collectLocal()
                assertEquals(QuickCollectorSdk.Status.OK, local.status)
                val data = checkNotNull(local.envelope)
                val parsed = CollectionDecoder.decode(data.toByteArray(), 47)
                assertTrue(ids.add(parsed.envelope.scanId))
                assertEquals(AndroidQuickV1.VERSION, parsed.envelope.plan)
                assertEquals(AndroidQuickV1.ITEMS.size, local.planned)
                assertEquals(parsed.samples.size, local.payloads)
                harness.sendStatus(0, android.os.Bundle().apply {
                    putString("localQuick", "bytes=${data.size()} collectUs=${local.collectUs} payloads=${local.payloads}")
                })
            }
        }
        // Explicit history only. No foreground Activity exists in the standalone Java host.
        // Drive the host lifecycle explicitly, including on locked devices. Use the real display service.
        class TestHost : android.app.Application() {
            init { attachBaseContext(harness.targetContext.applicationContext) }
            var callbacks: ActivityLifecycleCallbacks? = null
            override fun registerActivityLifecycleCallbacks(callback: ActivityLifecycleCallbacks) {
                check(callbacks == null)
                callbacks = callback
            }
            override fun unregisterActivityLifecycleCallbacks(callback: ActivityLifecycleCallbacks) {
                assertSame(callbacks, callback)
                callbacks = null
            }
        }
        val app = TestHost()
        lateinit var registration: AutoCloseable
        harness.runOnMainSync { registration = screen.installDisplayHistory(app) }
        try {
            com.detectany.sdk.FullCollectorSdk(47, AndroidFullReaders.screen(app, screen)).use { sdk ->
                fun snapshot(): com.detectany.protocol.platformtrial.ScreenSample {
                    val id = token(16)
                    val (grant, frame) = authorize(id)
                    val bytes = checkNotNull(sdk.collect(id, grant, frame, 1).request).toByteArray()
                    val block = Wire.fullBlocks(bytes, id, grant).getValue(Slot.SCREEN.item.itemId)
                    return Wire.screenTrial(Wire.boundSample(block.payload.toByteArray()).sample.toByteArray())
                }
                assertEquals(History.HISTORY_WAITING, snapshot().history)
                val callback = checkNotNull(app.callbacks)
                lateinit var page: android.app.Activity
                harness.runOnMainSync {
                    page = object : android.app.Activity() {
                        override fun checkSelfPermission(permission: String) =
                            harness.targetContext.checkSelfPermission(permission)
                    }
                    callback.onActivityStarted(page)
                }
                assertEquals(History.HISTORY_ACTIVE, snapshot().history)
                if (android.os.Build.VERSION.SDK_INT >= 35) {
                    assertEquals(android.content.pm.PackageManager.PERMISSION_DENIED,
                        page.checkSelfPermission(android.Manifest.permission.DETECT_SCREEN_RECORDING))
                    val handle = checkNotNull(screen.registerRecording(page) { it.run() })
                    try {
                        assertEquals(Recording.RECORDING_UNAVAILABLE, snapshot().recording)
                    } finally {
                        handle.close()
                    }
                    assertEquals(Recording.RECORDING_UNKNOWN, snapshot().recording)
                }
                harness.runOnMainSync { callback.onActivityStopped(page) }
                assertEquals(History.HISTORY_WAITING, snapshot().history)
                harness.runOnMainSync {
                    registration.close()
                    assertNull(app.callbacks)
                    callback.onActivityStarted(page)
                }
                assertEquals(History.HISTORY_OFF, snapshot().history)
            }
        } finally {
            harness.runOnMainSync { registration.close() }
        }
        val denied = InstrumentTargets.EndpointReader { error("callback without permission") }
        assertEquals(android.content.pm.PackageManager.PERMISSION_DENIED,
            harness.targetContext.checkSelfPermission(android.Manifest.permission.INTERNET))
        AndroidFullReaders.v26Offline(47, original, sockets, properties, harness.targetContext, targets,
            behavior, apps, instrument, endpoint = denied).use { sdk ->
            val id = token(16)
            val (grant, frame) = authorize(id)
            val request = checkNotNull(sdk.collect(id, grant, frame, 1).request)
            val block = Wire.fullBlocks(request.toByteArray(), id, grant).getValue(Slot.INSTRUMENT.item.itemId)
            assertEquals(ExecutionStatus.OK, block.status)
            val facts = Wire.instrumentTrial(Wire.boundSample(block.payload.toByteArray()).sample.toByteArray())
            assertEquals(Quality.QUALITY_UNAVAILABLE, facts.getQuality(5))
        }
    }
}
