package com.detectany.online

import com.detectany.collector.BoundedRunner
import com.detectany.protocol.AndroidQuickV1
import com.detectany.sdk.internal.QuickRead
import com.google.protobuf.ByteString
import java.security.SecureRandom

internal class AndroidQuick : OnlineSdk.Reader {
    private val runner = BoundedRunner()
    private val random = SecureRandom()

    override fun collect(started: Long, budget: Long): ByteArray {
        val inputs = QuickTable.inputs().asList()
        val scan = ByteString.copyFrom(ByteArray(16).also(random::nextBytes))
        val plan = AndroidQuickV1.VERSION
        val items = AndroidQuickV1.ITEMS
        val blocks = QuickRead(scan, plan, items, inputs.take(4), inputs.subList(4, 21),
            inputs.last(), runner).read(started, budget)
        return com.detectany.sdk.internal.QuickProjection(scan, plan, items).envelope(blocks).toByteArray()
    }

    override fun close() = runner.close()
}
