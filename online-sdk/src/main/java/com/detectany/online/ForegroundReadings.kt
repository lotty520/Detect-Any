package com.detectany.online

import android.app.Activity
import android.app.Application
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.hardware.input.InputManager
import android.os.*
import android.view.InputDevice
import android.view.MotionEvent
import android.view.ViewTreeObserver
import android.view.Window
import com.detectany.core.nativeplatform.views.screen.*
import com.detectany.protocol.ObservationV4.*
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/** A separate instance per approved L2/L3 round. Platform registrations stay on the UI thread. */
internal class ForegroundReadings(private val owner: Activity, private val consent: ScanConsent) :
    Application.ActivityLifecycleCallbacks, AutoCloseable {
    private val main = Handler(Looper.getMainLooper())
    private val closed = AtomicBoolean()
    private var registered = false
    private var token = 0L
    private var snapshot: (() -> Pair<Reading,Reading>)? = null
    private fun active() = !closed.get() && consent.isCandidate && consent.tier != OnlineSdk.Tier.L1 &&
        consent.active("integrity",consent.tier)
    private val lease = ForegroundLease(::active,::subscribe)
    private val focus = ViewTreeObserver.OnWindowFocusChangeListener { focused ->
        if (registered && active()) lease.focus(focused)
    }
    private val expires = Runnable { lease.expire { consent.close() }; close() }

    internal fun endpointAllowed() = lease.endpointAllowed()

    fun start() {
        if (!active()) return
        main.post {
            if (!active() || registered || owner.isDestroyed || owner.isFinishing) return@post
            registered = true
            owner.application.registerActivityLifecycleCallbacks(this)
            main.postDelayed(expires,30_000)
            // The Activity can already be resumed while the consent dialog still has focus.
            owner.window.decorView.viewTreeObserver.addOnWindowFocusChangeListener(focus)
            lease.resume(owner.hasWindowFocus())
        }
    }

    private fun subscribe(generation: Long): AutoCloseable {
        val display = DisplayView { false }
        display.update(owner)
        val events = DisplayEventWindow { SystemClock.elapsedRealtime() }
        val listener = object : DisplayManager.DisplayListener {
            private fun record(kind: DisplayEventWindow.Kind) {
                if (lease.current(generation)) events.record(kind)
            }
            override fun onDisplayAdded(id: Int) = record(DisplayEventWindow.Kind.ADDED)
            override fun onDisplayRemoved(id: Int) = record(DisplayEventWindow.Kind.REMOVED)
            override fun onDisplayChanged(id: Int) = record(DisplayEventWindow.Kind.CHANGED)
        }
        val manager = try {
            owner.getSystemService(DisplayManager::class.java)?.also { it.registerDisplayListener(listener,main) }
        } catch (_: SecurityException) { null }
        val recordings = RecordingSessions { SystemClock.elapsedRealtime() }
        val permission = Build.VERSION.SDK_INT >= 35 && owner.checkSelfPermission(
            android.Manifest.permission.DETECT_SCREEN_RECORDING) == PackageManager.PERMISSION_GRANTED
        val recording = if (permission) RecordingView.register(owner,{ main.post(it) },recordings) else null
        val previous = owner.window.callback
        val callback = object : Window.Callback by previous {
            override fun dispatchTouchEvent(event: MotionEvent): Boolean {
                if (lease.current(generation) && owner.hasWindowFocus()) {
                    val virtual = try { event.device?.isVirtual == true } catch (_: SecurityException) { false }
                    lease.record(generation,event.flags,virtual,event.deviceId,
                        event.actionMasked == MotionEvent.ACTION_DOWN && event.isFromSource(InputDevice.SOURCE_MOUSE))
                }
                return previous.dispatchTouchEvent(event)
            }
        }
        owner.window.callback = callback
        token = generation
        snapshot = {
            val state = when {
                Build.VERSION.SDK_INT < 35 -> "UNSUPPORTED"
                !permission -> "RESTRICTED"
                else -> recordings.snapshot().state.name
            }
            val history = if (manager == null) emptyMap() else events.snapshot()
            val first = display.frame(owner)
            val second = display.frame(owner)
            val view = displayRows(state,history,first,second)
            view to lease.input(generation,devices())
        }
        return AutoCloseable {
            snapshot = null
            if (owner.window.callback === callback) owner.window.callback = previous
            display.remove(owner)
            try {
                manager?.unregisterDisplayListener(listener)
            } finally {
                recording?.close()
            }
        }
    }

    private fun devices(): List<Pair<Int,String>>? {
        val input = owner.getSystemService(InputManager::class.java) ?: return null
        return try {
            val ids = input.inputDeviceIds
            if (ids.size > 128) return null
            ids.map { id ->
                val device = input.getInputDevice(id) ?: return null
                id to "${device.supportsSource(InputDevice.SOURCE_MOUSE)},${device.name}"
            }
        } catch (_: SecurityException) { null }
    }

    private fun displayRows(recording: String, history: Map<String,String>,
        first: DisplayView.Frame, second: DisplayView.Frame): Reading {
        val rows = mutableListOf<Row>()
        fun add(key: String, value: Any?) {
            if (value != null) rows.add(Row(key,value.toString().toByteArray()))
        }
        add("api",Build.VERSION.SDK_INT)
        add("recording",recording)
        add("history",history[DisplayEventWindow.STATE] ?: "UNAVAILABLE")
        add("added",history["screen.displayAdded"])
        add("removed",history["screen.displayRemoved"])
        add("changed",history["screen.displayChanged"])
        add("route",if (first.video == second.video) second.video.route.name else "UNKNOWN")
        if (first.video == second.video) add("presentation",second.video.presentation)
        val panels = second.panels
        val state = when {
            first.truncated || second.truncated -> "TRUNCATED"
            first.panels == null || panels == null -> "UNAVAILABLE"
            panels != first.panels || panels.isEmpty() || panels.distinctBy { it.id }.size != panels.size -> "UNKNOWN"
            panels.any { it.name.orEmpty().toByteArray().size > 510 } -> "TRUNCATED"
            else -> "COMPLETE"
        }
        add("panels",state)
        if (state == "COMPLETE") {
            if (first.self == second.self) add("self",second.self)
            panels.orEmpty().forEach { add("panel:${it.id}","n:${it.name.orEmpty()}") }
        }
        return Reading(if (state == "COMPLETE" && recording in listOf("VISIBLE","NOT_VISIBLE") &&
            history[DisplayEventWindow.STATE] == "ACTIVE") State.COMPLETE else State.PARTIAL,rows)
    }

    fun finish(): Pair<Reading,Reading> {
        val missing = Reading(State.UNAVAILABLE,emptyList())
        val task = FutureTask {
            if (lease.current(token) && owner.hasWindowFocus()) snapshot?.invoke() else null
        }
        return try {
            if (!active() || !main.post(task)) return missing to missing
            task.get(100,TimeUnit.MILLISECONDS) ?: (missing to missing)
        } catch (_: TimeoutException) {
            missing to missing
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            missing to missing
        } catch (failure: java.util.concurrent.ExecutionException) {
            throw java.io.IOException("Window unavailable",failure.cause)
        } finally {
            task.cancel(false)
            main.removeCallbacks(task)
            close()
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false,true)) return
        val release = Runnable {
            main.removeCallbacks(expires)
            if (registered) {
                owner.window.decorView.viewTreeObserver.takeIf { it.isAlive }
                    ?.removeOnWindowFocusChangeListener(focus)
                owner.application.unregisterActivityLifecycleCallbacks(this)
            }
            registered = false
            lease.close()
        }
        if (Looper.myLooper() == main.looper) release.run() else main.post(release)
    }

    override fun onActivityResumed(activity: Activity) { if (owner === activity) lease.resume(activity.hasWindowFocus()) }
    override fun onActivityPaused(activity: Activity) { if (owner === activity) lease.pause() }
    override fun onActivityStopped(activity: Activity) { if (owner === activity) lease.pause() }
    override fun onActivityDestroyed(activity: Activity) { if (owner === activity) close() }
    override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
    override fun onActivityStarted(activity: Activity) = Unit
    override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
}
