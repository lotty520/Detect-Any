package com.detectany.collectors.behavior

import com.detectany.core.model.CollectorResult
import com.detectany.core.model.SupercallSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Test proc parsing and result comparison on the host. */
class BehaviorLogicTest {

    @Test
    fun legacyOptionHasNoFallback() {
        fun configured(vararg options: Long) = BehaviorCollector(
            options.map { SupercallSpec("ksu_prctl", magic1 = it) },
        ).legacyPrctlOption
        assertEquals(0xdeadbeefL, configured(0xdeadbeefL))
        assertEquals(0x8abc1234L, configured(0x8abc1234L))
        assertEquals(null, configured())
        assertEquals(null, configured(1L))
        assertEquals(null, configured(0xdeadbeefL, 0xdeadbeefL))
    }

    @Test fun kernelEvidenceRequiresCompleteAndExactIdentity() {
        val spec = SupercallSpec("ksu_reboot", magic1 = 11, magic2 = 22)
        fun inspect(head: String = "ret=0;errno=0;complete=1", fd: String = "anon_inode:[ksu_driver]",
                    config: SupercallSpec? = spec, abi: String = "arm64-v8a"): String? {
            val round = BehaviorProbes()
            val observations = round.ksuSupercall(11, 22, config, abi, arrayOf(head, fd))
            assertEquals("behavior.ksu_supercall", observations.single().ruleId)
            return round.meta["root.0"]
        }
        assertTrue(inspect()!!.startsWith("behavior.ksu_supercall:1:arm64-v8a:"))
        assertEquals(null, inspect(fd = "/fixture/ksu_driver"))
        assertEquals(null, inspect(head = "ret=0;errno=0;complete=0"))
        assertEquals(null, inspect(head = "ret=-1;errno=1;complete=1"))
        assertEquals(null, inspect(config = null))
        assertEquals(null, inspect(config = spec.copy(magic1 = 1)))
        assertEquals(null, inspect(abi = "unknown"))
    }

    @Test fun protocolIdentityChangesOnlyWithTheObservedProtocol() {
        fun mark(spec: SupercallSpec, errno: Long = 0): String? {
            val probe = BehaviorProbes()
            probe.apatchSupercall(spec, "arm64-v8a", { true }, offset = 2) { _, _ -> longArrayOf(7, errno, 0) }
            assertTrue("root.0" !in probe.meta)
            return probe.meta["root.2"]
        }
        assertTrue(mark(config)!!.startsWith("behavior.apatch_supercall:1:arm64-v8a:"))
        assertEquals(mark(config), mark(config.copy()))
        assertTrue(mark(config) != mark(config.copy(helloCmd = 43)))
        assertEquals(null, mark(config, 2))
        assertEquals(null, mark(config.copy(helloMagic = 6)))
    }

    @Test
    fun parsesPpidWithSpacedComm() {
        // Locate the last closing parenthesis before reading process fields.
        val stat = "4728 (Some Process) S 731 4728 710 0 -1 1077952832"
        val ppidField = stat.substringAfterLast(')').trim().split(Regex("\\s+"))[1]
        assertEquals("731", ppidField)
    }

    @Test
    fun apatchHelloCmdLayout() {
        val spec = SupercallSpec("apatch_supercall", superkey = "fixture",
            helloCmd = (0x1158L shl 16) or 0x1000L, helloMagic = 0x11581158L)
        var calls = 0
        val round = BehaviorProbes()
        val hit = round.apatchSupercall(spec, "arm64-v8a", { true }) { key, cmd ->
            calls++
            assertEquals("fixture", key)
            assertEquals(0x11581000L, cmd)
            longArrayOf(0x11581158L, 0, 1)
        }.single()
        assertEquals("behavior.apatch_supercall", hit.ruleId)
        assertEquals("B", hit.confidence.name)
        assertEquals("MATCH", round.meta["apd.outcome"])
        assertTrue(BehaviorProbes().apatchSupercall(spec.copy(helloMagic = 99), "arm64-v8a", { true }) { _, _ ->
            calls++
            longArrayOf(0x11581158L, 0, 0)
        }.isEmpty())
        assertEquals(2, calls)
    }

    private val config = SupercallSpec("apatch_supercall", superkey = "fixture", helloCmd = 42, helloMagic = 7)

    @Test
    fun gatesUseProcessAbiAndNeverInvoke() {
        assertEquals("unknown", BehaviorProbes.processAbi("arm64-v8a", false))
        assertEquals("armeabi-v7a", BehaviorProbes.processAbi("armeabi-v7a", false))
        fun checkGate(abi: String, spec: SupercallSpec?, outcome: String, reason: String) {
            val round = BehaviorProbes()
            round.apatchSupercall(spec, abi, { false }) { _, _ -> error("unexpected call") }
            assertEquals(outcome, round.meta["apd.outcome"])
            assertEquals(reason, round.meta["apd.reason"])
            assertTrue("apatchRet" !in round.meta)
        }
        checkGate("armeabi-v7a", config, "UNSUPPORTED", "ABI")
        checkGate("unknown", config, "UNKNOWN", "NO_RESULT")
        checkGate("arm64-v8a", null, "NOT_RUN", "CONFIG")
        checkGate("arm64-v8a", config.copy(helloMagic = 0), "NOT_RUN", "CONFIG")
        checkGate("arm64-v8a", config, "NOT_RUN", "GATED")
    }

    @Test
    fun lateRoundCannotOverwriteAnotherResult() {
        val collector = BehaviorCollector()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val late = FutureTask {
            collector.collectRound {
                val result = apatchSupercall(config, "arm64-v8a", { true }) { _, _ -> longArrayOf(7, 0, 0) }
                started.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                result
            }
        }
        Thread(late).start()
        assertTrue(started.await(5, TimeUnit.SECONDS))
        val failed = collector.collectRound {
            apatchSupercall(config, "arm64-v8a", { true }) { _, _ -> longArrayOf(-38, 38, 5) }
        }
        release.countDown()
        assertEquals("MATCH", late.get(5, TimeUnit.SECONDS).meta["apd.outcome"])
        assertEquals("NO_MATCH", failed.meta["apd.outcome"])
        assertEquals("38", failed.meta["apatchErrno"])
        assertTrue(failed.findings.isEmpty())
        val blocked = collector.collectRound {
            apatchSupercall(config, "arm64-v8a", { true }) { _, _ -> error("sensitive") }
        }
        assertEquals(CollectorResult.Status.BLOCKED, blocked.status)
        assertTrue("apd.outcome" !in blocked.meta && "sensitive" !in blocked.meta.values)
        assertTrue(collector.collectRound { emptyList() }.meta.isEmpty())
    }

    @Test
    fun ksuMagics() {
        assertEquals(0xDEADBEEFL, BehaviorCollector.KSU_MAGIC1)
        assertEquals(0xCAFEBABEL, BehaviorCollector.KSU_MAGIC2)
    }
}
