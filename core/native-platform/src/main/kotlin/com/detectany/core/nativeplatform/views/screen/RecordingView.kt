package com.detectany.core.nativeplatform.views.screen

import android.app.Activity
import android.os.Build
import android.view.WindowManager
import java.util.concurrent.Executor

enum class RecordingState { VISIBLE, NOT_VISIBLE, UNKNOWN, UNSUPPORTED, UNAVAILABLE }
data class RecordingSnapshot(
    val state: RecordingState,
    val generation: Long = 0,
    val changedAt: Long = 0,
    val fromCallback: Boolean = false,
)

/** Each registration owns only its own state. A late callback cannot reopen a closed session. */
class RecordingSessions(private val clock: () -> Long) {
    private var sequence = 0L
    private val active = linkedMapOf<Long, RecordingSnapshot>()
    private val failed = mutableSetOf<Long>()

    @Synchronized fun snapshot(): RecordingSnapshot =
        active.values.lastOrNull() ?: RecordingSnapshot(if (failed.isEmpty()) RecordingState.UNKNOWN else RecordingState.UNAVAILABLE)

    fun start(register: ((RecordingState) -> Unit) -> Pair<RecordingState, AutoCloseable>): AutoCloseable {
        val id = synchronized(this) { (++sequence).also { active[it] = RecordingSnapshot(RecordingState.UNKNOWN, it) } }
        val handle = try {
            val (initial, close) = register { state ->
                synchronized(this) {
                    if (id in active) active[id] = RecordingSnapshot(state, id, clock(), true)
                }
            }
            synchronized(this) {
                if (active[id]?.fromCallback == false) active[id] = RecordingSnapshot(initial, id, clock())
            }
            close
        } catch (_: RuntimeException) {
            synchronized(this) { active.remove(id); failed.add(id) }
            null
        }
        return AutoCloseable {
            val release = synchronized(this) {
                failed.remove(id)
                active.remove(id) != null
            }
            if (release) try {
                handle?.close()
            } catch (_: Exception) {
                // The token is already invalid. Never expose platform exception text.
            }
        }
    }
}

object RecordingView {
    private val sessions = RecordingSessions { android.os.SystemClock.elapsedRealtime() }

    fun snapshot(api: Int) = if (api < 35) RecordingSnapshot(RecordingState.UNSUPPORTED) else sessions.snapshot()

    fun register(activity: Activity, executor: Executor): AutoCloseable? = register(activity, executor, sessions)

    fun register(activity: Activity, executor: Executor, scope: RecordingSessions): AutoCloseable? {
        if (Build.VERSION.SDK_INT < 35) return null
        return scope.start { update ->
            if (activity.checkSelfPermission(android.Manifest.permission.DETECT_SCREEN_RECORDING) !=
                android.content.pm.PackageManager.PERMISSION_GRANTED) throw SecurityException()
            subscribe(activity.windowManager, executor, update)
        }
    }

    // Optional host permission checked before entry. The library does not request it.
    @android.annotation.SuppressLint("MissingPermission")
    @android.annotation.TargetApi(35)
    private fun subscribe(manager: WindowManager, executor: Executor, update: (RecordingState) -> Unit):
        Pair<RecordingState, AutoCloseable> {
        fun decode(state: Int) = when (state) {
            WindowManager.SCREEN_RECORDING_STATE_VISIBLE -> RecordingState.VISIBLE
            WindowManager.SCREEN_RECORDING_STATE_NOT_VISIBLE -> RecordingState.NOT_VISIBLE
            else -> RecordingState.UNKNOWN
        }
        val callback = java.util.function.Consumer<Int> { update(decode(it)) }
        val initial = manager.addScreenRecordingCallback(executor, callback)
        return decode(initial) to AutoCloseable { manager.removeScreenRecordingCallback(callback) }
    }
}
