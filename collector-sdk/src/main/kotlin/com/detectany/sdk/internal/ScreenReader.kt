package com.detectany.sdk.internal

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.input.InputManager
import android.os.Build
import com.detectany.core.nativeplatform.views.ServiceViews
import com.detectany.core.nativeplatform.views.screen.DebugView
import com.detectany.core.nativeplatform.views.screen.DebugViews
import com.detectany.core.nativeplatform.views.screen.DisplayHistory
import com.detectany.core.nativeplatform.views.screen.Endpoints
import com.detectany.core.nativeplatform.views.screen.InputView
import com.detectany.core.nativeplatform.views.screen.RecordingState
import com.detectany.core.nativeplatform.views.screen.RecordingView
import com.detectany.core.nativeplatform.views.screen.ScreenTable
import com.detectany.core.nativeplatform.views.screen.serviceStates
import com.detectany.protocol.platformtrial.*
import com.detectany.sdk.AndroidFullReaders
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.ScreenSession
import java.io.File
import kotlin.math.roundToInt

internal class ScreenReader(private val app: Context, private val session: ScreenSession,
                            private val includeRemote: Boolean = true) :
    FullCollectorSdk.ConfiguredReader {
    override val configuration get() = session.configuration

    override fun read(): FullCollectorSdk.Snapshot {
        val api = Build.VERSION.SDK_INT
        val recording = RecordingView.snapshot(api).state
        val debug = DebugViews.read(app, includePower = false)
        val touch = session.touch()
        val display = session.display.sample(app)
        checkpoint()
        val input = try {
            app.getSystemService(InputManager::class.java)?.let(session.pointer::sample)
        } catch (_: RuntimeException) {
            null
        }
        val endpoints = ScreenTable.read(AndroidFullReaders.allowTable(api), session.marker) {
            File("/proc/net/unix").inputStream()
        }
        checkpoint()
        val services = if (!includeRemote) Remote(Apps.APPS_UNAVAILABLE) else remote(session.packages, { name ->
            try {
                @Suppress("DEPRECATION")
                app.packageManager.getPackageInfo(name, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }, { ServiceViews.settings(app) })
        return encode(recording, display, input, endpoints, services, touch, debug, DisplayHistory.snapshot())
    }

    class Remote(val state: Apps, val services: List<Service> = emptyList())

    companion object {
        private fun checkpoint() {
            if (Thread.currentThread().isInterrupted) throw InterruptedException()
        }

        fun remote(packages: Set<String>, visible: (String) -> Boolean, settings: () -> String?): Remote {
            if (packages.isEmpty()) return Remote(Apps.APPS_NOT_CONFIGURED)
            val matches = ArrayList<String>()
            for (pkg in packages) {
                checkpoint()
                val present = try {
                    visible(pkg)
                } catch (_: RuntimeException) {
                    return Remote(Apps.APPS_UNAVAILABLE)
                }
                if (!present) continue
                if (matches.size == 64) return Remote(Apps.APPS_UNAVAILABLE)
                matches.add(pkg)
            }
            if (matches.isEmpty()) return Remote(Apps.APPS_CONFIGURED)
            val value = try {
                settings()?.takeIf { it.length <= 65536 }
            } catch (_: RuntimeException) {
                null
            }
            return Remote(Apps.APPS_CONFIGURED, serviceStates(matches, value).map {
                Service.valueOf("SERVICE_" + it.name)
            })
        }

        fun encode(recording: RecordingState, display: Map<String, String>, input: Map<String, String>?,
                   endpoints: Endpoints, remote: Remote, touch: InputView.Snapshot?, debug: DebugView,
                   history: Map<String, String>): FullCollectorSdk.Snapshot {
            val total = touch?.total ?: 0
            fun count(ratio: Float?) = ((ratio ?: 0f) * total).roundToInt()
            val bytes = ScreenSample.newBuilder().setVersion(1)
                .setRecording(Recording.valueOf("RECORDING_" + recording.name))
                .setDisplay(Access.valueOf("ACCESS_" + display.getValue("screen.display")))
                .setRoute(Route.valueOf("ROUTE_" + display.getValue("screen.route")))
                .setLocation(Location.valueOf("LOCATION_" + display.getValue("screen.location")))
                .setAssociation(Association.valueOf("ASSOCIATION_" + display.getValue("screen.association")))
                .setSelfTool(display.getValue("screen.selfTool").toBooleanStrict())
                .setInput(Input.valueOf("INPUT_" + (input?.getValue("screen.input") ?: "UNAVAILABLE")))
                .setPointer(Pointer.valueOf("POINTER_" + (input?.getValue("screen.pointer") ?: "UNAVAILABLE")))
                .setEndpoint(Access.valueOf("ACCESS_" + endpoints.access.name))
                .setEndpoints(endpoints.count)
                .setApps(remote.state).addAllServices(remote.services)
                .setTouchUnavailable(touch == null).setTotal(total)
                .setDirect(touch?.directEvents ?: 0).setPartial(touch?.partialEvents ?: 0)
                .setAccessibility(count(touch?.accessibilityRatio)).setVirtual(count(touch?.virtualRatio))
                .setSynthetic(count(touch?.syntheticRatio))
                .setDebugUnavailable(false)
                .setDeveloper(reading(debug.developer)).setUsb(reading(debug.usb))
                .setWireless(reading(debug.wireless)).setDebuggable(reading(debug.debuggable))
                .setAttached(reading(debug.attached))
                .setHistory(History.valueOf("HISTORY_" + (history["screen.displayEvents"] ?: "OFF")))
                .setAdded(history["screen.displayAdded"]?.toInt() ?: 0)
                .setRemoved(history["screen.displayRemoved"]?.toInt() ?: 0)
                .setChanged(history["screen.displayChanged"]?.toInt() ?: 0)
                .build().toByteArray()
            require(bytes.size <= 512)
            return FullCollectorSdk.Snapshot(bytes)
        }
    }
}
