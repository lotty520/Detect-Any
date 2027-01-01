package com.detectany.online

import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import com.detectany.protocol.ObservationV4.*

class HardwareProofTest {
    @Test fun candidateOnlyCreatesAndReleasesOneL3Key() {
        var calls = 0
        var releases = 0
        val nonce = ByteArray(32) { it.toByte() }
        fun reader(tier: OnlineSdk.Tier) = PlatformReadings(tier,
            declarations = { HardwareProof.declarations("1","2026-03-01","28") },
            proof = { challenge ->
                assertArrayEquals(nonce,challenge)
                object : AttestationSource {
                    override fun attest(): AttestationSource.Result? { calls++; return null }
                    override fun close() { releases++ }
                }
            })
        for (tier in listOf(OnlineSdk.Tier.L1,OnlineSdk.Tier.L2))
            assertThrows(java.io.IOException::class.java) { reader(tier).attest(nonce) }
        val active = reader(OnlineSdk.Tier.L3)
        assertEquals(listOf("2","202603","2"),active.read(Field.CLAIM).rows.map { it.value().decodeToString() })
        assertEquals(State.UNAVAILABLE,active.attest(nonce).state)
        active.close()
        assertThrows(java.io.IOException::class.java) { active.attest(nonce) }
        assertEquals(1,calls)
        assertEquals(1,releases)
    }
    @Test fun cleanupChecksTheSameAliasAndPropagatesStorageFailures() {
        val alias = "temporary-fixture"
        val keys = mutableSetOf(alias, "unrelated")
        repeat(2) {
            removeTemporaryKey(alias, { keys.remove(it) }, keys::contains)
            assertEquals(setOf("unrelated"), keys)
        }
        val failure = assertThrows(IllegalStateException::class.java) {
            removeTemporaryKey(alias, {}, { it == alias })
        }
        assertEquals(false, failure.message.orEmpty().contains(alias))
        assertThrows(java.security.KeyStoreException::class.java) {
            removeTemporaryKey(alias, { throw java.security.KeyStoreException() }, { false })
        }
        assertThrows(SecurityException::class.java) {
            removeTemporaryKey(alias, {}, { throw SecurityException() })
        }
    }

    @Test fun failedCleanupPreventsProofAndPreservesInterruption() {
        var closes = 0
        fun reader(interrupt: Boolean) = PlatformReadings(OnlineSdk.Tier.L3, proof = { nonce ->
            object : AttestationSource {
                override fun attest(): AttestationSource.Result {
                    if (interrupt) throw InterruptedException()
                    return AttestationSource.Result(nonce, emptyList())
                }
                override fun close() {
                    closes++
                    throw java.security.KeyStoreException()
                }
            }
        })
        assertThrows(java.security.KeyStoreException::class.java) { reader(false).attest(ByteArray(32)) }
        val stopped = assertThrows(InterruptedException::class.java) { reader(true).attest(ByteArray(32)) }
        assertEquals(java.security.KeyStoreException::class.java, stopped.suppressed.single().javaClass)
        assertEquals(2, closes)
    }

    @Test fun declarationsAreBoundedAndMissingIsDistinctFromUnlocked() {
        assertArrayEquals(ByteArray(6), HardwareProof.declarations(null, null, null))
        assertArrayEquals(ByteArray(6), HardwareProof.declarations("unknown", "2025-02-29", "0"))
        assertArrayEquals(ByteArray(6), HardwareProof.declarations("2", "2026-01", "-1"))
        for ((version, group) in listOf(25 to 1, 26 to 2, 35 to 2, 36 to 3)) {
            for ((lock, value) in listOf("0" to 1, "1" to 2)) {
                assertArrayEquals(ByteBuffer.allocate(6).put(value.toByte()).putInt(202402).put(group.toByte()).array(),
                    HardwareProof.declarations(lock,"2024-02-29",version.toString()))
            }
        }
    }
}
