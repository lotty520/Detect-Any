package com.detectany.online

import com.detectany.next.NextFrame
import com.detectany.next.SourceProofWindow
import com.detectany.protocol.ObservationV4.*

/** Proof timing includes key cleanup. Session cancellation takes precedence. */
internal object SourceProof {
    @JvmStatic
    fun finish(key:String, round:ByteArray, observed:com.detectany.sources.SourceFrame.Packet, reader:CandidateSession.Source, active:()->Boolean):NextFrame.Frame {
        val fields=observed.frame.readings
        val matchedPort=observed.frame.matchedPort
        if (fields.getValue(Field.CLAIM).state != State.COMPLETE) {
            return NextFrame.Frame(fields + (Field.ATTESTATION to Reading(State.UNAVAILABLE,emptyList())),
                matchedPort,NextFrame.Timing(NextFrame.Phase.ERROR,null))
        }
        return SourceProofWindow().collect(key,round,fields,matchedPort,observed.access,object:SourceProofWindow.Source {
            override fun read(challenge:ByteArray):List<ByteArray> {
                val result=reader.attest(challenge)
                if (result.state==State.RESTRICTED) throw SecurityException()
                require(result.state==State.UNAVAILABLE || result.state==State.COMPLETE)
                return result.rows.map { it.value() }
            }
            override fun cleanup() {} // Closed and checked inside PlatformReadings.attest
        },active)
    }
}
