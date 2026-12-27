package com.detectany.sdk.internal

import com.detectany.protocol.Limits
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString

/** Pilot-only session wrapper around the shared grant-free observations. */
internal open class DeviceProjection(val grant: SessionGrant) :
    QuickProjection(grant.scanId, grant.plan, grant.itemsList) {

    fun encodeRequest(request: ByteString, blocks: List<ObservationBlock>): ByteArray {
        require(request.size() == 16)
        val message = EvaluationRequest.newBuilder().setMajor(1).setMinor(0).setRequestId(request)
            .setSessionId(grant.sessionId).setChallenge(grant.challenge)
            .setEnvelope(envelope(blocks).toByteString()).build()
        require(message.serializedSize <= Limits.PILOT.frame)
        return message.toByteArray()
    }
}
