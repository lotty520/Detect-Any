package com.detectany.core.nativeplatform.views.screen

import android.app.Activity
import android.content.Context
import android.hardware.display.DisplayManager
import android.media.MediaRouter
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.WeakHashMap
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/** Entries are accessed on the main thread only. No Activity is retained by worker requests. */
class DisplayView(private val matchesTool: (String?) -> Boolean) {
    companion object {
        const val MAX_DISPLAYS = 32
        const val MAX_ROUTES = 64
        fun routeLimitExceeded(size: Int) = size > MAX_ROUTES
        private const val WAIT_NS = 100_000_000L
        fun withinBudget(elapsedNs: Long) = elapsedNs in 0L..WAIT_NS
    }

    private val simulated = Regex("""Overlay #\d+""")

    enum class Route { DEFAULT, AVAILABLE, SELECTED, REMOTE, UNAVAILABLE, UNKNOWN, TRUNCATED }
    data class Video(val route: Route, val presentation: Int? = null, val identity: Any? = null)
    data class Panel(val id: Int, val name: String?, val knownExternal: Boolean = false)
    data class Frame(val panels: List<Panel>?, val self: Int?, val video: Video, val truncated: Boolean = false)

    fun compare(before: Frame, after: Frame): Map<String, String> {
        val panels = after.panels
        val truncated = before.truncated || after.truncated || maxOf(
            before.panels?.size ?: 0, panels?.size ?: 0,
        ) > MAX_DISPLAYS
        val displays = when {
            truncated -> Access.TRUNCATED
            panels == null || before.panels == null -> Access.UNAVAILABLE
            panels.isEmpty() || panels != before.panels || panels.distinctBy { it.id }.size != panels.size -> Access.UNKNOWN
            else -> Access.COMPLETE
        }
        val video = if (before.video == after.video) after.video else Video(Route.UNKNOWN)
        val reliable = video.route in setOf(Route.DEFAULT, Route.AVAILABLE, Route.SELECTED, Route.REMOTE)
        val valid = displays == Access.COMPLETE
        val self = panels?.singleOrNull { it.id == after.self }?.takeIf { valid && before.self == after.self }
        val association = when {
            !valid || !reliable -> "UNKNOWN"
            video.presentation == null -> "NONE"
            panels.orEmpty().none { it.id == video.presentation } -> "UNKNOWN"
            video.presentation == self?.id -> "SELF"
            else -> "OTHER"
        }
        val meta = mutableMapOf(
            "screen.route" to video.route.name, "screen.association" to association,
            "screen.display" to displays.name,
            "screen.location" to when (self?.id) { null -> "UNKNOWN"; 0 -> "DEFAULT"; else -> "SECONDARY" },
        )
        if (valid) {
            meta["screen.displays"] = panels.orEmpty().count { it.id != 0 }.toString()
            meta["screen.simulated"] = panels.orEmpty().count { it.id != 0 && simulated.matches(it.name.orEmpty()) }.toString()
            meta["screen.toolDisplays"] = panels.orEmpty().count { it.id != 0 && matchesTool(it.name) }.toString()
        }
        meta["screen.selfTool"] = (self != null && !self.knownExternal && matchesTool(self.name)).toString()
        return meta
    }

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
        if (routeLimitExceeded(count)) return Video(Route.TRUNCATED)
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
        if (screens != null && screens.size > MAX_DISPLAYS) return Frame(null, self, route, true)
        val panels = runCatching {
            screens?.map {
                if (!it.isValid) return Frame(null, self, route)
                Panel(it.displayId, it.name)
            }?.sortedBy { it.id }
        }.getOrNull()
        return Frame(panels, self, route)
    }

    fun sample(context: Context): Map<String, String> {
        val missing = Frame(null, null, Video(Route.UNAVAILABLE))
        if (Looper.myLooper() == Looper.getMainLooper()) return compare(missing, missing)
        val handler = Handler(Looper.getMainLooper())
        val task = FutureTask { compare(frame(context), frame(context)) }
        return try {
            val start = System.nanoTime()
            if (!handler.post(task)) return compare(missing, missing)
            // A completed Future may be returned even after the worker's deadline.
            val remaining = WAIT_NS - (System.nanoTime() - start)
            val result = task.get(remaining.coerceAtLeast(0L), TimeUnit.NANOSECONDS)
            if (withinBudget(System.nanoTime() - start)) result else compare(missing, missing)
        } catch (e: Exception) {
            if (e is InterruptedException) Thread.currentThread().interrupt()
            compare(missing, missing)
        } finally {
            task.cancel(false)
            handler.removeCallbacks(task)
        }
    }
}
