package com.detectany.app

import android.os.SystemClock
import android.view.MotionEvent
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.apptrial.AppSample
import com.detectany.protocol.apptrial.AppState
import com.detectany.protocol.mounttrial.CaState
import com.detectany.protocol.mounttrial.MountLayout
import com.detectany.protocol.platformtrial.Apps
import com.detectany.protocol.platformtrial.ScreenSample
import com.detectany.sdk.FullCollectorSdk
import org.junit.Assert.*
import org.junit.Test

class AppSdkCoverageTest {
    @Test fun foregroundEvidenceIsScopedAndEmptyTargetsAreExplicit() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as DetectAnyApp
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            createOfflineFullSdk(app).use { sdk ->
                fun scan(): ScreenSample {
                    val result = sdk.collectLocal()
                    assertEquals(FullCollectorSdk.Status.OK, result.status)
                    val samples = CollectionDecoder.decode(checkNotNull(result.envelope).toByteArray(), OFFLINE_PROFILE).samples
                    val apps = samples.getValue(Slot.APPS.item.itemId) as AppSample
                    assertEquals(AppState.UNCONFIGURED, apps.state)
                    assertEquals(0, apps.relationsCount)
                    val layout = samples.getValue(Slot.MOUNTS.item.itemId) as MountLayout
                    assertEquals(CaState.CA_COMPLETE, layout.round.caState)
                    val screen = samples.getValue(Slot.SCREEN.item.itemId) as ScreenSample
                    assertEquals(Apps.APPS_NOT_CONFIGURED, screen.apps)
                    assertEquals(0, screen.servicesCount)
                    return screen
                }

                // An isolated down/cancel pair must not activate a UI action.
                scenario.onActivity { activity ->
                    val time = SystemClock.uptimeMillis()
                    for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_CANCEL)) {
                        val event = MotionEvent.obtain(time, time, action, 0f, 0f, 0)
                        try { activity.dispatchTouchEvent(event) } finally { event.recycle() }
                    }
                }
                val active = scan()
                assertFalse(active.touchUnavailable)
                assertTrue(active.total >= 2)
                scenario.moveToState(Lifecycle.State.CREATED)
                val paused = scan()
                assertTrue(paused.touchUnavailable)
                assertEquals(0, paused.total)
                scenario.moveToState(Lifecycle.State.RESUMED)
                val resumed = scan()
                assertFalse(resumed.touchUnavailable)
                assertEquals(0, resumed.total)
                scenario.recreate()
                val recreated = scan()
                assertFalse(recreated.touchUnavailable)
                assertEquals(0, recreated.total)
            }
        }
    }
}
