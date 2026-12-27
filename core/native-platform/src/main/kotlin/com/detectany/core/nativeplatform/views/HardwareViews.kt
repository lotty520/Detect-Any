package com.detectany.core.nativeplatform.views

import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.opengl.EGL14.*
import android.opengl.GLES20
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

object HardwareViews {
    fun sysprop(key: String): String? = (System.getProperty(key) as? String)
        ?: runCatching {
            val pi = Class.forName("android.os.SystemProperties")
            val get = pi.getMethod("get", String::class.java)
            get.invoke(null, key) as? String
        }.getOrNull()?.takeIf { it.isNotBlank() }

    fun uidMismatch(text: String, uid: Int): Boolean {
        val match = Regex("uid_(\\d+)").find(text) ?: return false
        return match.groupValues[1].toIntOrNull()?.let { it != uid } ?: false
    }

    /** Only the legacy local diagnostic uses the first reading. */
    class Rhythm(val count: Int, val spanMs: Long, val constant: Boolean, val first: FloatArray)

    internal class Window {
        private var start = 0L
        private var count = 0
        private val first = FloatArray(3)
        private var constant = true
        private val ready = CountDownLatch(1)

        fun record(now: Long, values: FloatArray) {
            if (ready.count == 0L || values.size < 3) return
            if (count == 0) {
                start = now
                values.copyInto(first, endIndex = 3)
            }
            for (i in first.indices) if (first[i] != values[i]) constant = false
            count++
            if (count >= 24 || (count >= 16 && now - start >= 120)) ready.countDown()
        }

        fun await(): Rhythm? = if (ready.await(300, TimeUnit.MILLISECONDS))
            result(SystemClock.elapsedRealtime()) else null

        fun result(now: Long): Rhythm? {
            if (ready.count != 0L || now - start < 100L) return null
            return Rhythm(count, now - start, constant, first)
        }
    }

    fun rhythm(sm: SensorManager): Rhythm? {
        val sensor = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) ?: return null
        val window = Window()
        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) =
                window.record(SystemClock.elapsedRealtime(), event.values)
            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
        }
        val thread = HandlerThread("sensor-rhythm").apply { start() }
        try {
            val registered = try {
                sm.registerListener(listener, sensor, SensorManager.SENSOR_DELAY_FASTEST, Handler(thread.looper))
            } catch (_: RuntimeException) {
                false
            }
            return if (registered) window.await() else null
        } finally {
            try {
                sm.unregisterListener(listener)
            } finally {
                thread.quitSafely()
            }
        }
    }

    /** Only bind an offscreen surface on a worker with no current context. */
    fun renderer(): String? = try {
        queryRenderer()
    } catch (_: RuntimeException) {
        null
    } catch (_: LinkageError) {
        null
    }

    private fun queryRenderer(): String? {
        if (eglGetCurrentContext() != EGL_NO_CONTEXT) return null
        val display = eglGetDisplay(EGL_DEFAULT_DISPLAY)
        val version = IntArray(2)
        if (display == EGL_NO_DISPLAY || !eglInitialize(display, version, 0, version, 1)) return null
        try {
            val attrs = intArrayOf(EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8,
                EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_NONE)
            val configs = arrayOfNulls<android.opengl.EGLConfig>(1)
            val count = IntArray(1)
            if (!eglChooseConfig(display, attrs, 0, configs, 0, 1, count, 0) || count[0] == 0) return null
            val config = configs[0] ?: return null
            val surface = eglCreatePbufferSurface(display, config,
                intArrayOf(EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE), 0)
            if (surface == EGL_NO_SURFACE) return null
            try {
                val ctx = eglCreateContext(display, config, EGL_NO_CONTEXT,
                    intArrayOf(EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE), 0)
                if (ctx == EGL_NO_CONTEXT) return null
                try {
                    if (!eglMakeCurrent(display, surface, surface, ctx)) return null
                    try {
                        return GLES20.glGetString(GLES20.GL_RENDERER)
                    } finally {
                        eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT)
                    }
                } finally {
                    eglDestroyContext(display, ctx)
                }
            } finally {
                eglDestroySurface(display, surface)
            }
        } finally {
            eglTerminate(display)
        }
    }
}
