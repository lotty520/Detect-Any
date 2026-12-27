package com.detectany.collectors.behavior

import com.detectany.core.model.SupercallSpec
import com.detectany.core.nativeplatform.*
import kotlin.test.*

class BehaviorObservationTest {
    private val config = SupercallSpec("ksu_reboot", 1, 2)
    private val reply = SupercallSpec("apatch_supercall", superkey = "fixture", helloCmd = 3, helloMagic = 4)

    @Test fun captureDescriptorShapeAndReplyWithoutProtocolValues() {
        val facts = BehaviorObservation()
        val round = BehaviorProbes(facts)
        val rows = round.ksuSupercall(1, 2, config, "arm64-v8a",
            arrayOf("ret=1;errno=0;complete=1", "other", "near_ksu_driver", "anon_inode:[ksu_driver]"))
        assertEquals(2, rows.size)
        assertEquals(listOf(false, true), facts.descriptors)
        assertEquals(BehaviorObservation.Channel.COMPLETE, facts.channel)
        assertTrue("root.1" in round.meta && "root.0" !in round.meta)
        round.apatchSupercall(reply, "arm64-v8a", { false }) { _, _ -> error("gated") }
        assertEquals(BehaviorObservation.Reply.GATED, facts.reply)
        round.apatchSupercall(reply, "arm64-v8a", { true }, rows.size) { _, _ -> longArrayOf(4, 1, 9) }
        assertEquals(BehaviorObservation.Reply.MATCH_WITH_ERROR, facts.reply)
        assertFalse("root.2" in round.meta)
        round.apatchSupercall(reply, "arm64-v8a", { true }, rows.size) { _, _ -> longArrayOf(4, 0, 9) }
        assertEquals(BehaviorObservation.Reply.MATCH, facts.reply)
        assertTrue("root.2" in round.meta)
        repeat(30) { facts.descriptor(false) }
        assertTrue(facts.valid)
        facts.descriptor(true)
        assertFalse(facts.valid)
    }

    @Test fun deniedAndFailedViewsAreNeverAgreement() {
        val facts = BehaviorObservation()
        var count = 0
        val executor = TriplePathExecutor(object : SyscallBackend {
            override fun statSvc(path: String): StatOutcome = when (++count) {
                1 -> throw SecurityException()
                2 -> StatOutcome.Errno(13)
                else -> StatOutcome.Errno(2)
            }
            override fun statLibc(path: String): StatOutcome = StatOutcome.Errno(20)
        }) { StatOutcome.Errno(2) }
        assertEquals(1, BehaviorProbes(facts).tripleDifferences(executor).size)
        assertEquals(listOf("UNAVAILABLE", "UNAVAILABLE", "ERRNO"), facts.comparisons.map { it.name })
    }

    @Test fun rejectSnapshotDriftBeforeCallingNativeCode() {
        val entries = listOf(config, reply, SupercallSpec("ksu_prctl", magic1 = 0x80000001L))
        BehaviorCollector(entries).observeOnce(entries)
        assertFailsWith<IllegalArgumentException> {
            BehaviorCollector(entries).observeOnce(entries.drop(1) + config.copy(magic2 = 99))
        }
    }
}
