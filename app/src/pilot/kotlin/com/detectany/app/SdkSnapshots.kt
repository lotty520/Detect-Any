package com.detectany.app

import com.detectany.collector.FullRequest
import com.detectany.protocol.AndroidFullV1.Slot
import com.detectany.protocol.v1.SessionGrant
import com.detectany.protocol.v1.SessionResponse
import com.detectany.protocol.v1.SessionStatus
import com.detectany.sdk.FullCollectorSdk
import com.google.protobuf.ByteString

/** Test-only replay. Both encoders use the same captured bytes, with no second probe. */
internal class SdkSnapshots(
    private val id: ByteString, private val grant: SessionGrant, private val configuration: Int, now: Long,
) {
    private val reference = FullRequest(id, grant, configuration, now)
    private val readers = mutableMapOf<Slot, FullCollectorSdk.Reader>()

    fun add(slot: Slot, bytes: ByteArray, groups: List<Int> = emptyList(),
            domains: List<Int> = emptyList(), shared: List<Boolean> = emptyList()) {
        reference.add(slot, bytes, groups, domains, shared)
        val snapshot = FullCollectorSdk.Snapshot(bytes, groups, domains, shared)
        readers[slot] = FullCollectorSdk.Reader { snapshot }
    }

    fun finish(now: Long): ByteArray {
        val expected = reference.finish(now)
        val response = SessionResponse.newBuilder().setMajor(1).setMinor(0).setRequestId(id)
            .setStatus(SessionStatus.GRANTED).setGrant(grant).build().toByteArray()
        return FullCollectorSdk(configuration, readers).use { sdk ->
            readers.clear()
            val result = sdk.collect(id, grant, response, now)
            check(result.status == FullCollectorSdk.Status.OK)
            checkNotNull(result.request).toByteArray().also {
                check(it.contentEquals(expected)) { "SDK L2 envelope differs" }
            }
        }
    }
}
