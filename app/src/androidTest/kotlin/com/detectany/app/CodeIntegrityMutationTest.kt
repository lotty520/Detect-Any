package com.detectany.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.collectors.codeintegrity.CodeIntegrityCollector
import com.detectany.core.nativeplatform.ElfJni
import com.detectany.core.nativeplatform.ProbeJni
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Exercise C7 against a modified reference copy without changing executable memory.
 */
@RunWith(AndroidJUnit4::class)
class CodeIntegrityMutationTest {

    @Test
    fun mutatedDiskCopyTriggersPrologueFinding() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val loc = CodeIntegrityCollector.locateOwnLib(ctx) ?: error("own lib not located")
        val original = File(loc.diskPath).readBytes()

        // Locate a known exported prologue and flip its first byte in the copy.
        val sym = "Java_com_detectany_core_nativeplatform_ProbeJni_ksuProbe"
        val vaddr = ElfJni.exportValue(loc.diskPath, sym)
        assertTrue("Expected a resolvable symbol", vaddr != 0L)
        val prologue = ElfJni.readAtVaddr(loc.diskPath, vaddr, 32)
        assertTrue("Expected a readable prologue", prologue != null && prologue!!.size >= 16)

        val mutated = original.copyOf()
        val idx = indexOf(mutated, prologue!!)
        assertTrue("Could not locate the prologue in the copy", idx >= 0)
        mutated[idx] = (mutated[idx].toInt() xor 0x5A).toByte()

        val mutatedPath = File(ctx.cacheDir, "libdetectany_native_mutated.so")
        mutatedPath.writeBytes(mutated)

        // Compare the modified reference with unmodified memory.
        val findings = com.detectany.collectors.codeintegrity.IntegrityAnalyzer
            .checkPrologues(mutatedPath.absolutePath, loc.base)
        assertTrue("Expected detection of the modified copy: ${findings.map { it.ruleId }}", findings.isNotEmpty())
        assertTrue(findings.any { it.ruleId.startsWith("integrity.prologue") })
        assertEquals(
            com.detectany.core.model.Confidence.A,
            findings.first { it.ruleId.startsWith("integrity.prologue") }.confidence,
        )
        mutatedPath.delete()
    }

    @Test
    fun diskReferenceAndGotMatchProcessWidth() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val loc = requireNotNull(CodeIntegrityCollector.locateOwnLib(ctx))
        val wide = android.os.Process.is64Bit()
        val width = if (wide) 8 else 4
        val elfClass = File(loc.diskPath).inputStream().use { input ->
            java.io.DataInputStream(input).run { readInt(); readUnsignedByte() }
        }
        assertEquals(if (wide) 2 else 1, elfClass)
        val sample = ElfJni.relocations(loc.diskPath).first { it.substringBefore('\t') == "close" }
        val slot = loc.base + sample.substringAfter('\t').toLong()
        val pointer = requireNotNull(ProbeJni.textRead(slot, width))
        assertEquals(width, pointer.size)
        assertTrue(pointer.any { it != 0.toByte() })
        println("C7-REFERENCE abi=${ProbeJni.compiledAbi()} elfClass=$elfClass slotBytes=$width")
    }

    @Test
    fun pristineDiskMatchesMemory() {
        val ctx = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val loc = CodeIntegrityCollector.locateOwnLib(ctx) ?: error("own lib not located")
        val findings = com.detectany.collectors.codeintegrity.IntegrityAnalyzer
            .checkPrologues(loc.diskPath, loc.base)
        val isEmu = android.os.Build.FINGERPRINT.contains("generic") || android.os.Build.PRODUCT.contains("sdk_gphone")
        if (isEmu) {
            assertEquals("Unexpected clean emulator findings: ${findings.map { it.ruleId }}", 0, findings.size)
        } else {
            // A genuine patch must contain readable memory bytes.
            val zeros = findings.filter { (it.raw["mem"] ?: "").isNotEmpty() && (it.raw["mem"] ?: "").all { c -> c == '0' } }
            assertTrue("Unexpected textRead artifacts: ${zeros.map { it.ruleId }}", zeros.isEmpty())
        }
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }
}
