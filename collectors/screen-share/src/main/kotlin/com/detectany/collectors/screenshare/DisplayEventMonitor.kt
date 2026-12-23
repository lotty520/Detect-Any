package com.detectany.collectors.screenshare

import android.app.Activity
import android.app.Application
import android.hardware.display.DisplayManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.Display
import java.util.WeakHashMap

/**
 * Optional, process-local C12 observation. Call from Application.onCreate on the main thread.
 * Each caller owns one handle, which must also be closed on the main thread.
 * Installing after an Activity has started waits for the next start callback.
 */
object DisplayEventMonitor {
    @Volatile private var owner: Lifecycle? = null

    @JvmStatic
    fun install(application: Application): AutoCloseable {
        checkMain()
        val lifecycle = owner ?: Lifecycle(application).also {
            it.attach()
            owner = it
        }
        check(lifecycle.application === application) { "Already installed for a different Application" }
        lifecycle.clients++
        var closed = false
        return AutoCloseable {
            checkMain()
            if (!closed) {
                closed = true
                if (--lifecycle.clients == 0) {
                    owner = null
                    lifecycle.detach()
                }
            }
        }
    }

    private fun checkMain() {
        check(Looper.myLooper() === Looper.getMainLooper()) { "Use the main thread" }
    }

    @JvmSynthetic
    internal fun snapshot(): Map<String, String> = owner?.read().orEmpty()

    // All lifecycle writes run on the main thread. Only the observation is read by scan workers.
    private class Lifecycle(val application: Application) : Application.ActivityLifecycleCallbacks {
        var clients = 0
        private val main = Handler(Looper.getMainLooper())
        private val started = WeakHashMap<Activity, Unit>()
        var registration: Registration? = null
            private set
        private val stop = Runnable { if (started.isEmpty()) stopListening() }
        @Volatile private var unavailable = false
        @Volatile private var window: DisplayEventWindow? = null

        fun attach() {
            try {
                application.registerActivityLifecycleCallbacks(this)
            } catch (_: RuntimeException) {
                unavailable = true
            }
        }

        fun read(): Map<String, String> = window?.snapshot()
            ?: mapOf(DisplayEventWindow.STATE to if (unavailable) "UNAVAILABLE" else "WAITING")

        override fun onActivityStarted(activity: Activity) {
            if (owner !== this) return
            main.removeCallbacks(stop)
            started[activity] = Unit
            if (registration != null) return
            try {
                val manager = application.getSystemService(DisplayManager::class.java)
                    ?: throw IllegalStateException("No display service")
                val next = Registration(manager)
                registration = next
                manager.registerDisplayListener(next, main)
                unavailable = false
                window = next.events
            } catch (_: RuntimeException) {
                stopListening()
                unavailable = true
            }
        }

        override fun onActivityStopped(activity: Activity) {
            if (started.remove(activity) == null || started.isNotEmpty()) return
            // A configuration change normally replaces the Activity within the same foreground visit.
            if (!activity.isChangingConfigurations || !main.postDelayed(stop, 1_000L)) stopListening()
        }

        private fun stopListening() {
            val old = registration
            registration = null
            window = null
            unavailable = false
            if (old != null) {
                try {
                    old.manager.unregisterDisplayListener(old)
                } catch (_: RuntimeException) {
                    // The detached registration can never publish to a newer window.
                    unavailable = true
                }
            }
        }

        fun detach() {
            main.removeCallbacks(stop)
            started.clear()
            stopListening()
            try {
                application.unregisterActivityLifecycleCallbacks(this)
            } catch (_: RuntimeException) {
                // Ownership was revoked before teardown, so late starts are ignored.
            }
        }

        override fun onActivityDestroyed(activity: Activity) = onActivityStopped(activity)
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
    }

    private class Registration(val manager: DisplayManager) : DisplayManager.DisplayListener {
        val events = DisplayEventWindow(SystemClock::elapsedRealtime)

        override fun onDisplayAdded(displayId: Int) = accept(displayId, DisplayEventWindow.Kind.ADDED)
        override fun onDisplayRemoved(displayId: Int) = accept(displayId, DisplayEventWindow.Kind.REMOVED)
        override fun onDisplayChanged(displayId: Int) = accept(displayId, DisplayEventWindow.Kind.CHANGED)

        private fun accept(id: Int, kind: DisplayEventWindow.Kind) {
            if (id != Display.DEFAULT_DISPLAY && id >= 0 && owner?.registration === this) events.record(kind)
        }
    }
}
