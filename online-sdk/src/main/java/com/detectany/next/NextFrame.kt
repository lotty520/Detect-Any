package com.detectany.next

import com.detectany.protocol.ObservationV4
import com.detectany.protocol.ObservationV4.*
import java.nio.ByteBuffer
import java.security.MessageDigest

/** Inner codec for the v6 envelope. This class does not submit requests. */
object NextFrame {
    const val PLAN = 5001
    const val TYPE = "application/vnd.detectany.observations-v5"
    const val BUDGET_NS = 5_000_000_000L
    private const val MAGIC = 0x44414f05
    private const val HEADER = 7

    enum class Phase(val code: Int) {
        FINISHED(1), ABSENT(2), RESTRICTED(3), ERROR(4), LOCAL_DEADLINE(5)
    }

    class Timing(val phase: Phase, val elapsedNs: Long?) {
        init {
            require(elapsedNs != null || phase == Phase.RESTRICTED || phase == Phase.ERROR)
            require(elapsedNs == null || elapsedNs in 0..BUDGET_NS)
            require(phase != Phase.LOCAL_DEADLINE || elapsedNs == BUDGET_NS)
        }
    }

    class Frame(val readings: Map<Field, Reading>, val matchedPort: Int?, val timing: Timing?)

    private fun checkPort(tier: Int, readings: Map<Field, Reading>, port: Int?) {
        require(tier in 1..3)
        if (tier == 1) {
            require(port == null)
            return
        }
        val mapping = readings.getValue(Field.MAPPING)
        val hosts = mapping.rows.filter { it.key() == "endpoint" }
        if (mapping.rows.isEmpty()) {
            require(port == null && mapping.state != State.COMPLETE)
            return
        }
        require(hosts.size == 1)
        val text = hosts.single().value().decodeToString(throwOnInvalidSequence = true)
        if (text == "unconfigured") {
            require(port == null && mapping.state == State.PARTIAL)
            return
        }
        require(text.length == 3 && text[0] in '1'..'5' && text[1] == ',' && text[2] in '1'..'3')
        if (text[2] == '1') require(port == null)
        else require(text[0] in "135" && port != null && port in 1..65535)
        if (text[0] in "234") require(mapping.state == State.PARTIAL)
    }

    private fun validate(tier: Int, frame: Frame) {
        checkPort(tier, frame.readings, frame.matchedPort)
        require((tier == 3) == (frame.timing != null))
        if (tier != 3) return
        val proof = frame.readings.getValue(Field.ATTESTATION)
        when (frame.timing!!.phase) {
            Phase.FINISHED -> {
                require(proof.state == State.COMPLETE && proof.rows.isNotEmpty())
                proof.rows.forEachIndexed { i, row -> require(row.key() == "chain:$i") }
            }
            Phase.RESTRICTED -> require(proof.state == State.RESTRICTED && proof.rows.isEmpty())
            else -> require(proof.state == State.UNAVAILABLE && proof.rows.isEmpty())
        }
    }

    /** The local outcome is determined after hardware challenge generation. */
    fun challenge(token: String, round: ByteArray, readings: Map<Field, Reading>, port: Int?): ByteArray {
        checkPort(3, readings, port)
        val base = ObservationV4.challenge(token, round, readings)
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update("DetectAny/L3/v5/".encodeToByteArray())
        digest.update(ByteBuffer.allocate(6).putInt(PLAN).putShort((port ?: 0).toShort()).array())
        return try { digest.digest(base) } finally { base.fill(0) }
    }

    fun encode(tier: Int, round: ByteArray, frame: Frame): ByteArray {
        validate(tier, frame)
        val bytes = ObservationV4.encode(tier, round, frame.readings)
        try {
            val port = frame.matchedPort
            val timing = frame.timing
            val size = HEADER + (if (port == null) 0 else 2) +
                (if (timing == null) 0 else if (timing.elapsedNs == null) 1 else 9) + bytes.size
            require(size <= ObservationV4.limit(tier))
            val out = ByteBuffer.allocate(size).putInt(MAGIC).putShort(PLAN.toShort())
            out.put((tier or (if (port == null) 0 else 4) or (if (timing?.elapsedNs == null) 0 else 8)).toByte())
            if (port != null) out.putShort(port.toShort())
            if (timing != null) {
                out.put(timing.phase.code.toByte())
                timing.elapsedNs?.let { out.putLong(it) }
            }
            return out.put(bytes).array()
        } finally { bytes.fill(0) }
    }

    fun decode(tier: Int, round: ByteArray, bytes: ByteArray): Frame {
        require(bytes.size in HEADER+1..ObservationV4.limit(tier))
        val input = ByteBuffer.wrap(bytes)
        require(input.int == MAGIC && input.short.toInt() == PLAN)
        val flags = input.get().toInt()
        require(flags in 1..15 && flags and 3 == tier)
        val hasTime = flags and 8 != 0
        require(!hasTime || tier == 3)
        val port = if (flags and 4 != 0) {
            require(tier >= 2 && input.remaining() >= 2)
            (input.short.toInt() and 65535).also { require(it > 0) }
        } else null
        val timing = if (tier == 3) {
            require(input.remaining() >= if (hasTime) 9 else 1)
            val code = input.get().toInt()
            val phase = requireNotNull(Phase.values().find { it.code == code })
            Timing(phase, if (hasTime) input.long else null)
        } else null
        val body = ByteArray(input.remaining())
        input.get(body)
        try {
            val decoded = ObservationV4.decode(tier, round, body)
            return Frame(decoded, port, timing).also { validate(tier, it) }
        } finally { body.fill(0) }
    }
}
