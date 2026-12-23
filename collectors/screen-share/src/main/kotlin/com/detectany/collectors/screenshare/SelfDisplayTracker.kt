package com.detectany.collectors.screenshare

import android.app.Activity
import android.content.Context
import android.hardware.display.DisplayManager
import android.media.MediaRouter
import android.os.Build
import android.os.Handler
import android.os.Looper
import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Frame
import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Panel
import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Route
import com.detectany.collectors.screenshare.VirtualDisplayClassifier.Video
import java.util.WeakHashMap
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/** Entries are accessed on the main thread only. No Activity is retained by worker requests. */
object SelfDisplayTracker {
    private val resumed = WeakHashMap<Activity, Unit>()
    fun update(activity: Activity) { resumed[activity] = Unit }
    fun remove(activity: Activity) { resumed.remove(activity) }

    @Suppress("DEPRECATION")
    private fun current(): Int? = resumed.keys.singleOrNull()?.let {
        val display = if (Build.VERSION.SDK_INT >= 30) it.display else it.windowManager.defaultDisplay
        display?.takeIf { screen -> screen.isValid }?.displayId
    }

    @Suppress("DEPRECATION")
    private fun video(context: Context): Video {
        val router = context.getSystemService(MediaRouter::class.java) ?: return Video(Route.UNAVAILABLE)
        val count = router.routeCount
        if (VirtualDisplayClassifier.routeLimitExceeded(count)) return Video(Route.TRUNCATED)
        val type = MediaRouter.ROUTE_TYPE_LIVE_VIDEO
        val selected = router.getSelectedRoute(type) ?: return Video(Route.UNKNOWN)
        val route = when {
            selected === router.defaultRoute -> {
                val available = (0 until count).any {
                    val item = router.getRouteAt(it)
                    item !== selected && item.isEnabled && item.supportedTypes and type != 0
                }
                if (available) Route.AVAILABLE else Route.DEFAULT
            }
            !selected.isEnabled || selected.supportedTypes and type == 0 -> return Video(Route.UNKNOWN)
            selected.playbackType == MediaRouter.RouteInfo.PLAYBACK_TYPE_REMOTE -> Route.REMOTE
            else -> Route.SELECTED
        }
        val display = selected.presentationDisplay
        if (display?.isValid == false) return Video(Route.UNKNOWN)
        return Video(route, display?.displayId, selected)
    }

    private fun frame(context: Context): Frame {
        val route = runCatching { video(context) }.getOrDefault(Video(Route.UNAVAILABLE))
        val self = runCatching { current() }.getOrNull()
        val screens = runCatching { context.getSystemService(DisplayManager::class.java)?.displays }.getOrNull()
        if (screens != null && screens.size > VirtualDisplayClassifier.MAX_DISPLAYS) return Frame(null, self, route, true)
        val panels = runCatching {
            screens?.map {
                if (!it.isValid) return Frame(null, self, route)
                Panel(it.displayId, it.name)
            }?.sortedBy { it.id }
        }.getOrNull()
        return Frame(panels, self, route)
    }

    private const val WAIT_NS = 100_000_000L
    internal fun withinBudget(elapsedNs: Long) = elapsedNs in 0L..WAIT_NS

    internal fun sample(context: Context): Pair<Map<String, String>, List<com.detectany.core.model.Finding>> {
        val missing = Frame(null, null, Video(Route.UNAVAILABLE))
        if (Looper.myLooper() == Looper.getMainLooper()) return VirtualDisplayClassifier.compare(missing, missing)
        val handler = Handler(Looper.getMainLooper())
        val task = FutureTask { VirtualDisplayClassifier.compare(frame(context), frame(context)) }
        return try {
            val start = System.nanoTime()
            if (!handler.post(task)) return VirtualDisplayClassifier.compare(missing, missing)
            // A completed Future may be returned even after the worker's deadline.
            val remaining = WAIT_NS - (System.nanoTime() - start)
            val result = task.get(remaining.coerceAtLeast(0L), TimeUnit.NANOSECONDS)
            if (withinBudget(System.nanoTime() - start)) result else VirtualDisplayClassifier.compare(missing, missing)
        } catch (e: Exception) {
            if (e is InterruptedException) Thread.currentThread().interrupt()
            VirtualDisplayClassifier.compare(missing, missing)
        } finally {
            task.cancel(false)
            handler.removeCallbacks(task)
        }
    }
}
