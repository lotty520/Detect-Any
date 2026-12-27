package com.detectany.fixtures

import com.detectany.sdk.InstrumentTargets
import com.detectany.sdk.VirtualTargets
import com.detectany.sdk.ScreenSession
import com.detectany.sdk.BehaviorTargets
import com.detectany.sdk.MountMemoryTargets

/** Public v26 test host input. Kept outside the SDK, Java sample APK and default application. */
fun publicReaderTable(
    provider: String, legacy: String, registration: String, devices: Map<String, List<Long>>,
) = MountMemoryTargets(
    provider, legacy, registration,
    listOf("zygisk", "lsposed"),
    listOf("lspd", "riru", "XposedBridge.jar", "libzygisk", "edxp"),
    listOf("libDroidPluginEngineProtected.so", "libjiagu_sdk_DroidPluginEngineProtected.so"),
    listOf("libdocker-jni-1.5.so", "libdocker-jni-1.5_compat.so"),
    devices,
)

fun publicBehaviorTable(first: Long, second: Long, command: Long, expected: Long,
                        option: Long, key: String) = BehaviorTargets(
    first, second, command, expected, option, key, "ksu_driver", "u:r:detectany_nonexistent_control:s0",
    listOf("u:r:magisk:s0", "u:r:ksu_file:s0", "u:r:lsposed:s0"),
    listOf("/system/lib64/libc.so", "/system/bin/sh", "/data/local/tmp"),
)

fun publicInstrumentTable() = InstrumentTargets(
    listOf("frida-agent", "linjector", "frida-gadget", "frida-server", "libfrida", "KittyMemory", "libdobby"),
    listOf("gum-js-loop", "pool-frida"),
)

fun publicVirtualTable() = VirtualTargets(
    listOf("generic", "google_sdk", "sdk_gphone", "vbox86", "nox", "ttVM", "ldplayer", "goldfish", "ranchu"),
    listOf("/dev/qemu_pipe", "/dev/goldfish_pipe", "/dev/socket/qemud", "/dev/vboxguest", "/proc/irq/9/vboxguest", "/data/bluestacks.prop", "/xbin/bstk"),
    listOf("Translator", "Bluestacks", "ttVM", "VBox", "Android Emulator", "SwiftShader"),
)

fun publicScreenSession(configuration: Int, packages: Set<String> = emptySet()) =
    ScreenSession(configuration, "scrcpy", packages)
