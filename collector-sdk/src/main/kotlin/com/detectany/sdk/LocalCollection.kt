package com.detectany.sdk

import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.Limits
import com.detectany.protocol.Wire
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString
import java.security.SecureRandom

/** A local observation, never an authorization or a verdict. No implicit logging or transmission. */
class LocalCollection<S> internal constructor(
    val status: S,
    val envelope: ByteString?,
    val planned: Int,
    val payloads: Int,
    val requestBytes: Int,
    val collectUs: Long,
)

/** Private one-use context. Its clock and replay state never enter the external session window. */
internal class LocalRound(plan: PlanRef, items: List<PlanItem>) {
    private companion object {
        val random = SecureRandom()
        fun token(size: Int) = ByteString.copyFrom(ByteArray(size).also(random::nextBytes))
    }

    val id = token(16)
    val grant: SessionGrant = SessionGrant.newBuilder().setPlan(plan).addAllItems(items)
        .setScanId(token(16)).setSessionId(token(16)).setChallenge(token(32))
        .setIssuedAtMs(1).setExpiresAtMs(10_001).setDeadlineMs(10_000).build()
    val frame: ByteArray = SessionResponse.newBuilder().setMajor(1).setMinor(0)
        .setRequestId(id).setGrant(grant).setStatus(SessionStatus.GRANTED).build().toByteArray()
    val window = ScanWindow()

    fun <S> finish(status: S, request: ByteString?, elapsedUs: Long): LocalCollection<S> {
        if (request == null) return LocalCollection(status, null, grant.itemsCount, 0, 0, elapsedUs)
        // Only bytes produced by our own bounded encoder reach this private path.
        val envelope: ByteString
        val payloads = if (grant.plan == AndroidQuickV1.VERSION) {
            val submission = Wire.submissionWithEnvelope(
                request.toByteArray(), false, Limits.PILOT, id, AndroidQuickV1.PLATFORM, grant)
            envelope = submission.envelope
            grant.itemsList.count {
                val block = checkNotNull(submission.blocks[it.itemId])
                block.paths != null || block.properties != null
            }
        } else {
            // FullCollectorSdk already validated the complete block map before returning.
            envelope = EvaluationRequest.parseFrom(request).envelope
            CollectionEnvelope.parseFrom(envelope).blocksList.count { it.hasPayload() }
        }
        return LocalCollection(status, envelope, grant.itemsCount, payloads, request.size(), elapsedUs)
    }
}
