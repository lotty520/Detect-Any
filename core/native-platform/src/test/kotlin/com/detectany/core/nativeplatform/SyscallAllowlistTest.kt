package com.detectany.core.nativeplatform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Verify the per-ABI guard independently of platform capability tests.
 */
class SyscallAllowlistTest {

    @Test
    fun arm64AllowlistMatchesDocumentedNrs() {
        assertEquals(setOf(56L, 57L, 79L, 48L, 43L, 142L, 167L, 45L), SyscallAllowlist.ARM64)
    }

    @Test
    fun arm32AllowlistMatchesDocumentedNrs() {
        // ARM EABI constants.
        assertEquals(setOf(322L, 6L, 327L, 334L, 266L, 88L, 172L), SyscallAllowlist.ARM32)
    }

    @Test
    fun arm32NumbersAreEabiNotCopiedFromArm64() {
        // Verify against NDK headers. ARM numbers 300 and 46 name unrelated operations.
        assertTrue(327L in SyscallAllowlist.ARM32, "ARM EABI uses 327 for fstatat64")
        assertEquals(emptySet<Long>(), SyscallAllowlist.ARM64 intersect SyscallAllowlist.ARM32, "The two number sets must be disjoint (close uses 57 and 6)")
        // Reject arm64 numbers in the ARM compatibility table.
        val eabiMeaningOfArm64Nrs = mapOf(
            45L to "brk",
            43L to "times",
            142L to "_newselect",
            167L to "undefined",
            117L to "undefined",
            48L to "undefined",
            56L to "undefined",
            57L to "setpgid",
            79L to "settimeofday",
        )
        eabiMeaningOfArm64Nrs.forEach { (nr, name) ->
            assertFalse(nr in SyscallAllowlist.ARM32, "arm64 number $nr maps to $name on ARM EABI and must stay off the arm32 allowlist")
        }
    }

    @Test
    fun historicalWrongArm32NumbersNeverReturn() {
        // ARM 300 is semctl.
        assertTrue(SyscallAllowlist.ARM32_FORBIDDEN.none { it in SyscallAllowlist.ARM32 })
        assertEquals(setOf(300L, 46L), SyscallAllowlist.ARM32_FORBIDDEN)
    }

    @Test
    fun statxNeverInAnyAllowlist() {
        assertFalse(SyscallAllowlist.STATX_ARM64 in SyscallAllowlist.ARM64)
        assertFalse(SyscallAllowlist.STATX_ARM32 in SyscallAllowlist.ARM32)
        assertFalse(SyscallAllowlist.STATX_ARM64 in SyscallAllowlist.ARM32)
        assertFalse(SyscallAllowlist.STATX_ARM32 in SyscallAllowlist.ARM64)
    }

    @Test
    fun allowlistsContainOnlyTheDocumentedSet() {
        // Only arm64 supports the extra operation.
        assertTrue(SyscallAllowlist.ARM64.size == 8 && SyscallAllowlist.ARM32.size == 7)
    }

    @Test
    fun retiredTracingCallsAreDenied() {
        assertFalse(117L in SyscallAllowlist.ARM64)
        assertFalse(26L in SyscallAllowlist.ARM32)
    }

    @Test
    fun archLookup() {
        assertEquals(SyscallAllowlist.ARM64, SyscallAllowlist.forArch("arm64-v8a"))
        assertEquals(SyscallAllowlist.ARM32, SyscallAllowlist.forArch("armeabi-v7a"))
        assertNull(SyscallAllowlist.forArch("x86_64"))
        assertNull(SyscallAllowlist.forArch(null))
    }

    @Test
    fun truncationHeuristicForPropValues() {
        // The legacy value buffer includes its terminator.
        assertEquals(92, SystemPropertiesBridge.PROP_VALUE_MAX)
        assertTrue("x".repeat(91).length >= SystemPropertiesBridge.PROP_VALUE_MAX - 1)
        assertFalse("short".length >= SystemPropertiesBridge.PROP_VALUE_MAX - 1)
    }
}
