package com.detectany.collectors.codeintegrity

import com.detectany.core.model.Collector
import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import android.content.Context
import com.detectany.core.model.ScanInput
import com.detectany.core.model.ObservedRound
import com.detectany.collectors.codeintegrity.IntegrityObservation.Target
import com.detectany.core.nativeplatform.ElfJni
import com.detectany.core.nativeplatform.NativePlatform
import com.detectany.core.nativeplatform.views.IntegrityViews
import com.detectany.collectors.memmap.MapsParser
import java.util.zip.ZipFile

/**
 * C7 checks function entries and import slots against an independent ELF reference.
 */
class CodeIntegrityCollector(
    private val ownLib: () -> OwnLibPath? = { locateOwnLib() },
    private val mapsReader: () -> List<String> = { java.io.File("/proc/self/maps").readLines() },
) : Collector {

    /** Library location and reference file. */
    data class OwnLibPath(val diskPath: String, val base: Long)

    override val id: CollectorId = CollectorId.C7_CODE_INTEGRITY

    fun observeOnce() = ObservedRound(this) {
        val facts = IntegrityObservation()
        val result = collectRound(facts)
        result to when {
            result.status == CollectorResult.Status.BLOCKED ->
                IntegrityObservation().apply { state = IntegrityObservation.State.FAILED }
            else -> facts.takeIf { it.valid }
        }
    }

    override fun collect(input: ScanInput): CollectorResult = collectRound(null)

    private fun collectRound(facts: IntegrityObservation?): CollectorResult {
        return try {
            val loc = ownLib()
                ?: return CollectorResult(collector = id, status = CollectorResult.Status.DEGRADED, meta = mapOf("reason" to "own lib not located"))
            val maps = MapsParser.parse(mapsReader())
            facts?.state = IntegrityObservation.State.LOCATED
            val findings = IntegrityAnalyzer.checkPrologues(loc.diskPath, loc.base, null, facts) +
                IntegrityAnalyzer.checkGot(loc.diskPath, loc.base, maps, null, facts)
            CollectorResult(
                collector = id,
                status = CollectorResult.Status.OK,
                findings = findings,
                meta = mapOf("lib" to loc.diskPath, "base" to loc.base.toString()),
            )
        } catch (e: Throwable) {
            CollectorResult(collector = id, status = CollectorResult.Status.BLOCKED, meta = mapOf("error" to (e.message ?: e.javaClass.simpleName)))
        }
    }

    companion object {
        internal const val LIB_NAME = IntegrityViews.LIB_NAME


        fun locateOwnLib(context: Context? = null): OwnLibPath? {
            NativePlatform.ensureLoaded()
            val maps = MapsParser.parse(java.io.File("/proc/self/maps").readLines())
            return IntegrityViews.locateOwnLib(context, maps)?.let { OwnLibPath(it.diskPath, it.base) }
        }

        internal fun referenceEntry(zip: ZipFile, abi: String) = IntegrityViews.referenceEntry(zip, abi)
    }
}

internal typealias ReferenceStamp = com.detectany.core.nativeplatform.views.ReferenceStamp

object IntegrityAnalyzer {
    fun localSymbol(entry: Boolean, slot: Int) = IntegrityViews.localSymbol(entry, slot)

    /** Local to one diagnostic scan. Count distinct imports separately from relocation slots. */
    internal class Coverage {
        val entryTotal = IntegrityViews.entryCount
        val importTotal = IntegrityViews.importCount
        var entriesCompared = 0
        var slots = 0
        var slotsCompared = 0
        var hasRelocations = false
        val imports = mutableSetOf<String>()
        val compared = mutableSetOf<String>()
    }

    /**
     * Compare the in-memory function entry with the reference bytes.
     */
    fun checkPrologues(libPath: String, base: Long): List<Finding> = checkPrologues(libPath, base, null)

    internal fun checkPrologues(
        libPath: String, base: Long, coverage: Coverage?, facts: IntegrityObservation? = null,
    ): List<Finding> {
        val findings = mutableListOf<Finding>()
        for (row in IntegrityViews.entries(libPath, base)) {
            if (coverage != null && row.complete) coverage.entriesCompared++
            facts?.compare(row.index, row.complete, row.equal)
            if (!row.equal) {
                val sym = localSymbol(true, row.index + 1)
                findings.add(
                    Finding(
                        ruleId = "integrity.prologue.$sym",
                        collector = CollectorId.C7_CODE_INTEGRITY,
                        confidence = Confidence.A,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "Collector entry prologue rewritten: $sym (memory bytes != disk bytes)",
                        raw = mapOf(
                            "symbol" to sym,
                            "vaddr" to row.address.toString(16),
                            "disk" to row.disk.take(12).joinToString("") { "%02x".format(it) },
                            "mem" to row.memory.take(12).joinToString("") { "%02x".format(it) },
                        ),
                    ),
                )
            }
        }
        return findings
    }

    /**
     * An import target should fall within a known library mapping.
     */
    fun checkGot(libPath: String, base: Long, maps: List<com.detectany.collectors.memmap.MapEntry>): List<Finding> =
        checkGot(libPath, base, maps, null)

    internal fun checkGot(
        libPath: String, base: Long, maps: List<com.detectany.collectors.memmap.MapEntry>, coverage: Coverage?,
        facts: IntegrityObservation? = null,
    ): List<Finding> {
        val findings = mutableListOf<Finding>()
        val relocs = runCatching { ElfJni.relocations(libPath) }.getOrDefault(emptyArray())
        coverage?.hasRelocations = relocs.isNotEmpty()
        facts?.relocations = relocs.isNotEmpty()
        for (row in IntegrityViews.imports(relocs, base, maps)) {
            val sym = localSymbol(false, row.slot)
            if (coverage != null) {
                coverage.slots++
                coverage.imports.add(sym)
                if (row.compared) {
                    coverage.slotsCompared++
                    coverage.compared.add(sym)
                }
            }
            val target = Target.valueOf(row.target.name)
            facts?.slot(row.slot, target)
            val resolved = row.resolved
            if (target == Target.ANONYMOUS) {
                // The target lies outside known libraries.
                findings.add(
                    Finding(
                        ruleId = "integrity.got_anon.$sym",
                        collector = CollectorId.C7_CODE_INTEGRITY,
                        confidence = Confidence.A,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "GOT[$sym] resolves into anonymous region 0x${resolved.toString(16)} (trampoline signature)",
                        raw = mapOf("symbol" to sym, "resolved" to resolved.toString(16)),
                    ),
                )
                continue
            }
            if (target == Target.DIFFERENT) {
                findings.add(
                    Finding(
                        ruleId = "integrity.got_hooked.$sym",
                        collector = CollectorId.C7_CODE_INTEGRITY,
                        confidence = Confidence.A,
                        category = Finding.Category.HOOK,
                        framework = null,
                        detail = "GOT[$sym] resolves to 0x${resolved.toString(16)}, expected 0x${row.expected.toString(16)} per disk (target ${row.path})",
                        raw = mapOf("symbol" to sym, "resolved" to resolved.toString(16), "expected" to row.expected.toString(16), "targetLib" to (row.path ?: "")),
                    ),
                )
            }
        }
        return findings
    }

    internal fun readSlot(address: Long, is64Bit: Boolean, read: (Long, Int) -> ByteArray?) =
        IntegrityViews.readSlot(address, is64Bit, read)

    internal fun bytesToLong(b: ByteArray) = IntegrityViews.bytesToLong(b)
}
