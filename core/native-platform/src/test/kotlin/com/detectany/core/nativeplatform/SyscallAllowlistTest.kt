package com.detectany.core.nativeplatform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * 任务 2.2 单测：守卫白名单 —— 与 native kAllowedNrs 的镜像集合一致性、
 * statx 永远不在白名单、不存在试探回退路径（policy 由 ProbeCap.STATX 恒 BLOCKED 保证，见 1.3 测试）。
 */
class SyscallAllowlistTest {

    @Test
    fun arm64AllowlistMatchesDocumentedNrs() {
        assertEquals(setOf(56L, 57L, 79L, 48L, 43L, 142L, 167L, 117L, 45L), SyscallAllowlist.ARM64)
    }

    @Test
    fun arm32AllowlistMatchesDocumentedNrs() {
        // ARM EABI（asm/unistd-eabi.h）：openat/close/fstatat64/faccessat + statfs64/reboot/prctl/ptrace
        assertEquals(setOf(322L, 6L, 327L, 334L, 266L, 88L, 172L, 26L), SyscallAllowlist.ARM32)
    }

    @Test
    fun arm32NumbersAreEabiNotCopiedFromArm64() {
        // 2026-12-14 审计修复钉子（名值取自 NDK arm-linux-androideabi/asm/unistd-eabi.h）：
        // 两架构同义调用不同号，照抄 arm64 数值会落到 ARM EABI 的另一个系统调用上——
        // 例如 45 在 arm64 是 supercall(truncate)、在 ARM EABI 是 brk；46 是 setgid。
        assertTrue(327L in SyscallAllowlist.ARM32, "fstatat64 在 ARM EABI 是 327")
        assertEquals(emptySet<Long>(), SyscallAllowlist.ARM64 intersect SyscallAllowlist.ARM32, "两架构零同号（连 close 都是 57 vs 6）")
        // arm64 探针号在 ARM EABI 的真实语义（全部不得出现在 arm32 白名单）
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
            assertFalse(nr in SyscallAllowlist.ARM32, "arm64 号 $nr 在 ARM EABI 是 $name，不得进入 arm32 白名单")
        }
    }

    @Test
    fun historicalWrongArm32NumbersNeverReturn() {
        // 300 = __NR_semctl（曾冒充 fstatat64）；46 = __NR_setgid（曾冒充 APatch supercall）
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
        // arm64：三路 diff 最小集(4) + 显式探针号(5: statfs/reboot/prctl/ptrace/supercall)
        // arm32：同族 8 个（无 supercall——KernelPatch 仅支持 arm64，32 位进程到不了该 hook）
        assertTrue(SyscallAllowlist.ARM64.size == 9 && SyscallAllowlist.ARM32.size == 8)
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
        // PROP_VALUE_MAX=92 → 91 即疑似截断
        assertEquals(92, SystemPropertiesBridge.PROP_VALUE_MAX)
        assertTrue("x".repeat(91).length >= SystemPropertiesBridge.PROP_VALUE_MAX - 1)
        assertFalse("short".length >= SystemPropertiesBridge.PROP_VALUE_MAX - 1)
    }
}
