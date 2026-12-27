package com.detectany.sdk

import com.detectany.core.nativeplatform.views.BehaviorViews
import com.detectany.core.nativeplatform.views.BehaviorViews.Reply
import com.detectany.protocol.runtimetrial.Channel
import com.detectany.sdk.internal.BehaviorReader
import org.junit.Assert.*
import org.junit.Test

class BehaviorReaderTest {
    @Test fun rejectedAbiAndGuardNeverInvoke() {
        fun gate(abi: String) = BehaviorViews.reply(abi, 1, { check(abi == "arm64-v8a"); false }) {
            error("unexpected call")
        }.reply
        assertEquals(Reply.UNSUPPORTED, gate("armeabi-v7a"))
        assertEquals(Reply.UNKNOWN, gate(BehaviorViews.processAbi("arm64-v8a", false)))
        assertEquals(Reply.GATED, gate("arm64-v8a"))
        assertEquals(Reply.MATCH_WITH_ERROR,
            BehaviorViews.reply("arm64-v8a", 1, { true }) { longArrayOf(1, 2, 3) }.reply)
    }

    @Test fun controlFailureSkipsRows() {
        val labels = listOf("a", "b", "c")
        assertTrue(BehaviorViews.labels("ctrl", labels) {
            assertEquals("ctrl", it)
            longArrayOf(-1, 22)
        }.isEmpty())
        val rows = BehaviorViews.labels("ctrl", labels) {
            when (it) {
                "a" -> longArrayOf(-1, 1)
                "b" -> longArrayOf(0, 1)
                else -> longArrayOf(0, 22)
            }
        }
        assertEquals(listOf("UNAVAILABLE", "DENIED", "OTHER"), rows.map { it.name })
    }

    @Test fun onlyExactAndPartialRelationsSurvive() {
        fun channel(vararg rows: String) = BehaviorReader.channel("arm64-v8a", arrayOf(*rows), "tag")
        val head = "ret=0;errno=0;complete=1"
        assertEquals(Channel.CHANNEL_NO_RESULT, channel().channel)
        assertEquals(Channel.CHANNEL_INCOMPLETE, channel(head + "x").channel)
        val result = channel(head, "anon_inode:[tag]", "path/tag", "unused")
        assertEquals(Channel.CHANNEL_COMPLETE, result.channel)
        assertEquals(listOf(true, false), result.descriptorsList)
        assertEquals(32, channel(head, *Array(32) { "tag" }).descriptorsCount)
        assertThrows(IllegalArgumentException::class.java) { channel(head, *Array(33) { "tag" }) }
    }

    @Test fun unapprovedProtocolFailsBeforeDispatch() {
        val values = listOf("a", "b", "c")
        assertThrows(IllegalArgumentException::class.java) {
            BehaviorTargets(1, 2, 3, 4, 5, "key", "tag", "ctrl", values, values)
        }
    }
}
