package com.detectany.sdk

import android.app.Activity
import android.app.Application
import android.os.Looper
import android.view.MotionEvent
import com.detectany.core.nativeplatform.views.screen.DisplayHistory
import com.detectany.core.nativeplatform.views.screen.DisplayView
import com.detectany.core.nativeplatform.views.screen.InputView
import com.detectany.core.nativeplatform.views.screen.PointerView
import com.detectany.core.nativeplatform.views.screen.RecordingView
import java.security.MessageDigest
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.Executor

/** Offline C12 input. Only a trusted local host supplies the marker and ordered package set. */
class ScreenSession @JvmOverloads constructor(
    internal val configuration: Int,
    internal val marker: String,
    packages: Set<String> = emptySet(),
) {
    internal val packages: Set<String>

    init {
        require(configuration > 0 && marker.length == 6)
        val digest = MessageDigest.getInstance("SHA-256").digest(marker.toByteArray())
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } ==
            "9af98926f1141e463b4ae17b37d890e8d94adaed2fed78f1733bbd89e20f9ad5")
        require(packages.size <= 256)
        val names = LinkedHashSet<String>()
        val syntax = Regex("[A-Za-z][A-Za-z_0-9]*(?:[.][A-Za-z][A-Za-z_0-9]*)+")
        for (name in packages) {
            require(name.length in 1..255 && syntax.matches(name))
            require(names.size < 256 && names.add(name))
        }
        this.packages = Collections.unmodifiableSet(names)
    }

    private fun matches(name: String?) = name.equals(marker, ignoreCase = true)
    internal val display = DisplayView(::matches)
    internal val pointer = PointerView(::matches)
    private val input = InputView(pointer)
    private val active = ForegroundOwners<Activity>(input::reset)

    private fun main() = check(Looper.myLooper() === Looper.getMainLooper())

    /** Call from onResume and onPause. Multiple foreground owners leave the display ambiguous. */
    fun resume(activity: Activity) {
        main()
        if (!active.resume(activity)) return
        display.update(activity)
        input.resume(activity)
    }

    fun pause(activity: Activity) {
        main()
        if (!active.pause(activity)) return
        display.remove(activity)
        input.pause(activity)
    }

    fun onMotionEvent(activity: Activity, event: MotionEvent) {
        main()
        if (active.single(activity)) input.onMotionEvent(event, activity)
    }

    internal fun touch() = active.snapshot(input::snapshot)

    /** Process-local opt-in monitors. Close the returned handles when the host stops observing. */
    fun installDisplayHistory(application: Application) = DisplayHistory.install(application)
    fun registerRecording(activity: Activity, executor: Executor) = RecordingView.register(activity, executor)
}

/** Never mix activity generations. A concurrent pause invalidates an in-progress snapshot. */
internal class ForegroundOwners<T : Any>(private val reset: () -> Unit) {
    private val owners = WeakHashMap<T, Unit>()
    private var generation = 0L

    @Synchronized fun resume(owner: T): Boolean {
        if (owners.put(owner, Unit) != null) return false
        generation++
        reset()
        return true
    }

    @Synchronized fun pause(owner: T): Boolean {
        if (owners.remove(owner) == null) return false
        generation++
        reset()
        return true
    }

    @Synchronized fun single(owner: T) = owners.size == 1 && owner in owners

    fun <V> snapshot(read: () -> V): V? {
        val token = synchronized(this) { if (owners.size == 1) generation else return null }
        val value = read()
        return synchronized(this) { if (token == generation && owners.size == 1) value else null }
    }
}
