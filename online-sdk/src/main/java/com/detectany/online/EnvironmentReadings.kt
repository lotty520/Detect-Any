package com.detectany.online

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Build
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.nativeplatform.views.HardwareViews
import com.detectany.core.nativeplatform.views.ProfileView
import com.detectany.protocol.ObservationV4.*
import java.io.File
import java.io.IOException

internal class EnvironmentReadings(private val check: () -> Unit) {
    private val rows = mutableListOf<Row>()
    private var partial = false

    private fun add(key: String, value: Any?) {
        check()
        if (value == null) return
        val data = value.toString().toByteArray()
        if (data.isEmpty() || data.size > Field.ENVIRONMENT.maxBytes || rows.size >= Field.ENVIRONMENT.maxRows)
            throw IOException("Environment budget")
        rows.add(Row(key,data))
    }

    private fun <T> optional(read: () -> T?): T? = try {
        check()
        read()
    } catch (_: SecurityException) {
        partial = true
        null
    }

    private fun fileState(path: String): String {
        if (File(path).exists()) return "present"
        return try {
            Os.stat(path)
            "unknown"
        } catch (e: ErrnoException) {
            when (e.errno) {
                OsConstants.ENOENT, OsConstants.ENOTDIR -> "absent"
                OsConstants.EACCES, OsConstants.EPERM -> "restricted"
                else -> "unknown"
            }
        }
    }

    internal fun fixed(file: (String) -> String, property: (String) -> String?): Reading {
        val paths = listOf("/dev/qemu_pipe", "/dev/goldfish_pipe", "/dev/socket/qemud", "/dev/vboxguest", "/proc/irq/9/vboxguest", "/data/bluestacks.prop", "/xbin/bstk")
        for (path in paths) {
            check()
            val state = optional { file(path) } ?: "restricted"
            if (state != "present" && state != "absent") partial = true
            add("file:$path",state)
        }
        for (name in listOf("ro.kernel.qemu","ro.boot.qemu.avd_name","ro.kernel.qemu.avd_name")) {
            check()
            val value = try { property(name) } catch (_: SecurityException) {
                partial = true
                add("property:$name","restricted")
                continue
            }
            if (value == null) partial = true
            add("property:$name",if (value == null) "unknown" else "value:$value")
        }
        return Reading(if (partial) State.PARTIAL else State.COMPLETE,rows)
    }

    private fun text(name: String, path: String) {
        check()
        val bytes = ProbeJni.readSelfFile(path,1024 * 1024 + 1)
        if (bytes == null || bytes.size > 1024 * 1024 || bytes.isEmpty()) {
            partial = true
            return
        }
        val chunks = textBlocks(bytes.decodeToString(),Field.ENVIRONMENT.maxBytes)
        if (chunks.size > 48 || rows.size + chunks.size > Field.ENVIRONMENT.maxRows - 10) {
            partial = true
            return
        }
        chunks.forEachIndexed { i, chunk -> add("$name:$i",chunk) }
    }

    internal fun sensors(accelerometer: () -> Boolean, gyroscope: () -> Boolean,
                         telephony: () -> Boolean, names: () -> String,
                         rhythm: () -> HardwareViews.Rhythm?) {
        val accel = optional(accelerometer)
        val gyro = optional(gyroscope)
        val phone = optional(telephony)
        add("accelerometer",accel)
        add("gyroscope",gyro)
        add("telephony",phone)
        val text = optional(names)
        if (text.isNullOrEmpty()) partial = true
        else textBlocks(text,Field.ENVIRONMENT.maxBytes).forEachIndexed { index, block ->
            add("sensors:$index",block)
        }
        // The wire only accepts timing samples with a complete sensor-presence tuple.
        if (accel == true && gyro != null && phone != null) {
            val sample = optional(rhythm)
            if (sample == null) partial = true else {
                add("samples",sample.count)
                add("span",sample.spanMs)
                add("constant",sample.constant)
            }
        }
    }

    fun read(app: Context): Reading {
        add("fingerprint",Build.FINGERPRINT)
        add("model",Build.MODEL)
        add("product",Build.PRODUCT)
        add("hardware",Build.HARDWARE)
        add("device",Build.DEVICE)
        val abi = Build.SUPPORTED_ABIS.firstOrNull()
        add("abi",abi)
        if (abi != null) text("cpu","/proc/cpuinfo")
        val sm = optional { app.getSystemService(SensorManager::class.java) }
        if (sm == null) partial = true else sensors(
            { sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null },
            { sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE) != null },
            { app.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY) },
            { sm.getSensorList(Sensor.TYPE_ALL).flatMap { listOf(it.name,it.vendor) }.distinct().joinToString("\n") },
            { HardwareViews.rhythm(sm) }
        )
        val user = ProfileView.read(app)
        add("system",user.system)
        add("managed",user.managed)
        add("profile",user.profile)
        add("type",user.typeName)
        add("visible",user.visible)
        val uid = Process.myUid()
        add("uid",uid)
        add("package",app.packageName)
        add("owners",optional { app.packageManager.getPackagesForUid(uid)?.takeIf { it.isNotEmpty() }?.joinToString("\n") })
        text("group","/proc/self/cgroup")
        add("directory",optional { app.filesDir?.parentFile?.absolutePath })
        check()
        add("renderer",HardwareViews.renderer())
        return fixed(::fileState,HardwareViews::sysprop)
    }
}
