package com.detectany.core.nativeplatform

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Exercise the native bridge on an emulator or physical device.
 */
@RunWith(AndroidJUnit4::class)
class NativeSmokeTest {

    private fun mappedLibc(): String? {
        // Use the final absolute path field to handle Android app mappings.
        File("/proc/self/maps").useLines { lines ->
            for (line in lines) {
                val path = line.trim().split(Regex("\\s+")).lastOrNull { it.startsWith("/") } ?: continue
                if (path.endsWith("/libc.so")) return path
            }
        }
        return null
    }

    @Test
    fun nativeLibraryLoads() {
        assertTrue(NativePlatform.nativeVersion().startsWith("detectany-native/"))
    }

    @Test
    fun tripleExecutorSvcLibcConsistentOnMappedLibc() {
        val libc = mappedLibc() ?: "/system/lib64/libc.so"
        val diff = TriplePathExecutor(JniSyscallBackend).probe(libc)
        assertEquals("svc and libc disagree: ${diff.svcVsLibc}", null, diff.svcVsLibc)
    }

    @Test
    fun elfSelfParseMatchesDlsym() {
        val libc = mappedLibc() ?: error("Missing libc.so in maps")
        val expected = ElfInspector().expectedRuntimeAddress(libc, "fopen")
        val actual = ElfJni.dlsymAddress("fopen")
        assertTrue("expected=$expected (disk st_value+base)", expected != null && expected != 0L)
        assertTrue("dlsym returned zero", actual != 0L)
        assertEquals("Disk lookup disagrees with dlsym", expected!!, actual)
    }

    @Test
    fun syscallGuardRejectsForeignNr() {
        val arm64 = android.os.Build.SUPPORTED_ABIS.firstOrNull() == "arm64-v8a"
        val allowedNr = if (arm64) 79L else 327L  // Use the correct ABI-specific stat operation.
        val statxNr = if (arm64) 291L else 397L
        assertTrue(SyscallJni.svcNrAllowed(allowedNr))
        assertTrue("The native guard must reject statx", !SyscallJni.svcNrAllowed(statxNr))
    }

    @Test
    fun propsListAndGetWork() {
        val bridge = SystemPropertiesBridge()
        val props = bridge.list()
        assertTrue("Empty property list", props.isNotEmpty())
        assertTrue("Missing ro.build.fingerprint", props.containsKey("ro.build.fingerprint"))
        assertNotNull("Could not read ro.build.type", bridge.get("ro.build.type"))
    }
}
