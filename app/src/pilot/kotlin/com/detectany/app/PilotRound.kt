package com.detectany.app

import com.detectany.sdk.internal.DeviceProjection

import com.detectany.engine.*
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString
import java.security.SecureRandom

/** Device test adapter. Only anonymous identifiers and authorized slots enter the envelope. */
private object LocalGrant {
    private val random = SecureRandom()
    fun id(size: Int) = ByteString.copyFrom(ByteArray(size).also(random::nextBytes))
    fun create(caps: IntArray): SessionGrant = SessionGrant.newBuilder().setPlan(PilotPlan.VERSION)
        .setSessionId(id(16)).setScanId(id(16)).setChallenge(id(32))
        .setIssuedAtMs(1).setExpiresAtMs(10001).setDeadlineMs(10000)
        .addAllItems(caps.map { PilotPlan.item(10 + it, it, true) }).build()
}

internal class PilotRound(vararg caps: Int) : DeviceProjection(LocalGrant.create(caps)) {
    val plan = PilotPlan(LocalGrant.id(16), grant, 10, emptySet())

    fun admit(vararg blocks: ObservationBlock): AcceptedFacts = Ingress.validate(encode(*blocks), plan)

    fun encode(vararg blocks: ObservationBlock) = encodeRequest(plan.request, blocks.toList())
}
