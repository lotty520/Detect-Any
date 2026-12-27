package com.detectany.sdk.internal

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Build
import android.os.Process
import com.detectany.core.nativeplatform.ProbeJni
import com.detectany.core.nativeplatform.views.HardwareViews
import com.detectany.core.nativeplatform.views.ProfileView
import com.detectany.protocol.platformtrial.*
import com.detectany.sdk.FullCollectorSdk
import com.detectany.sdk.VirtualTargets
import java.io.File

internal fun reading(value: Boolean?) = when (value) {
    true -> Reading.READING_YES
    false -> Reading.READING_NO
    null -> Reading.READING_UNKNOWN
}

internal class VirtualReader(private val app: Context, private val targets: VirtualTargets) : FullCollectorSdk.Reader {
    override fun read(): FullCollectorSdk.Snapshot {
        val fields = listOf(Build.FINGERPRINT, Build.MODEL, Build.PRODUCT, Build.HARDWARE)
        val out = VirtualSample.newBuilder().setVersion(1)
            .setBuilds(mask(targets.builds) { key -> fields.any { it.contains(key, true) } })
            .setQemu(HardwareViews.sysprop("ro.kernel.qemu") == "1")
            .setCuttlefish(listOf(Build.PRODUCT, Build.DEVICE).any { it.contains("cutf", true) || it.equals("cvd", true) })
            .setAvd(HardwareViews.sysprop("ro.boot.qemu.avd_name") != null ||
                HardwareViews.sysprop("ro.kernel.qemu.avd_name") != null)
            .setHardware(mask(targets.hardware) { File(it).exists() })
        val abi = Build.SUPPORTED_ABIS.firstOrNull()
        val cpu = if (abi != null) text("/proc/cpuinfo") else null
        out.arm = abi?.startsWith("arm") == true
        out.x86 = cpu != null && listOf("x86", "Intel", "AMD").any { cpu.contains(it, true) }

        val sm = optional { app.getSystemService(SensorManager::class.java) }
        val accel = sm?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null
        out.sensors = sm != null
        out.goldfish = sm != null && optional {
            sm.getSensorList(Sensor.TYPE_ALL).any {
                it.name.contains(targets.builds[7], true) || it.vendor.contains(targets.builds[7], true)
            }
        } == true
        out.accel = accel
        out.gyro = sm?.getDefaultSensor(Sensor.TYPE_GYROSCOPE) != null
        val rhythm = if (sm != null && accel) HardwareViews.rhythm(sm) else null
        out.samples = rhythm?.count ?: 0
        out.spanMs = (rhythm?.spanMs ?: 0L).also { require(it in 0..60000L) }.toInt()
        out.constant = rhythm?.constant == true
        out.telephony = sm != null && app.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)

        val user = ProfileView.read(app)
        val profile = ProfileView.classify(user.system, user.managed, user.profile, user.typeName)
        out.profile = Profile.valueOf("PROFILE_" + profile.type.name)
        out.basis = Basis.valueOf("BASIS_" + profile.basis.name)
        out.visiblePlusOne = user.visible?.let { require(it in 1..255); it + 1 } ?: 0
        val uid = Process.myUid()
        val packages = optional { app.packageManager.getPackagesForUid(uid) }
        out.missing = reading(packages?.takeIf { it.isNotEmpty() }?.let { app.packageName !in it })
        out.mismatch = reading(text("/proc/self/cgroup")?.let { HardwareViews.uidMismatch(it, uid) })
        out.path = reading(optional { app.filesDir?.parentFile?.absolutePath }?.let { !it.contains(app.packageName) })
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
        val renderer = HardwareViews.renderer()
        out.renderer = renderer != null
        out.gl = mask(targets.renderers) { renderer?.contains(it, true) == true }
        return FullCollectorSdk.Snapshot(out.build().toByteArray().also { require(it.size <= 512) })
    }

    private fun text(path: String): String? {
        val bytes = ProbeJni.readSelfFile(path, 1024 * 1024 + 1) ?: return null
        require(bytes.size <= 1024 * 1024)
        return bytes.toString(Charsets.UTF_8)
    }

    private inline fun <T> optional(read: () -> T?): T? = try {
        read()
    } catch (_: SecurityException) {
        null
    }

    companion object {
        fun mask(entries: List<String>, match: (String) -> Boolean): Int {
            var bits = 0
            entries.forEachIndexed { index, name -> if (match(name)) bits = bits or (1 shl index) }
            return bits
        }
    }
}
