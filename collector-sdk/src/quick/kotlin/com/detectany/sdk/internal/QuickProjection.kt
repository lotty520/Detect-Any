package com.detectany.sdk.internal

import com.detectany.protocol.FactProjection
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.Limits
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString

internal open class QuickProjection(val scanId: ByteString, private val planRef: PlanRef, val items: List<PlanItem>) {
    companion object {
        const val PATH = AndroidQuickV1.PATH
        const val TARGET = AndroidQuickV1.TARGET
        const val PAIR = AndroidQuickV1.PAIR
        const val BOOT = AndroidQuickV1.BOOT
    }

    /** Only locally projected blocks may enter this builder. */
    fun envelope(blocks: List<ObservationBlock>): CollectionEnvelope {
        val message = CollectionEnvelope.newBuilder().setMajor(1).setMinor(0)
            .setScanId(scanId).setPlan(planRef).setPlatform(AndroidQuickV1.PLATFORM)
            .addAllBlocks(blocks).build()
        require(message.serializedSize <= Limits.PILOT.envelope)
        return message
    }

    fun header(cap: Int): ObservationBlock.Builder {
        val item = items.single { it.capabilityId == cap }
        return ObservationBlock.newBuilder().setItemId(item.itemId).setCollectorId(item.collectorId)
            .setImplementationVersion(item.implementationVersion).setCapabilityId(cap)
            .setSchemaId(item.schemaId).setSchemaVersion(item.schemaVersion)
    }

    fun paths(rows: List<PathRow>): ObservationBlock {
        require(rows.size == 4)
        val present = rows.count { it.direct == Reading.PRESENT }
        val absent = rows.count { it.direct == Reading.ABSENT }
        val failed = rows.count { it.direct == Reading.READ_FAILED }
        val valid = present + absent
        val counts = PathCounts.newBuilder().setPresent(present).setAbsent(absent)
            .setInaccessible(rows.size - valid).setFailed(failed)
        val b = header(PATH).setCoverage(ItemCoverage.newBuilder().setProgress(Progress.FINISHED)
            .setPlanned(rows.size).setAttempted(rows.size).setResolved(valid).setPaths(counts))
        if (valid > 0) b.setPayload(FactProjection.paths(rows))
        return when {
            valid == rows.size -> b.setStatus(ExecutionStatus.OK).setReason(Reason.NONE)
            valid > 0 -> b.setStatus(ExecutionStatus.PARTIAL).setReason(Reason.RESTRICTED)
            failed == 0 -> b.setStatus(ExecutionStatus.PERMISSION_DENIED).setReason(Reason.ACCESS_DENIED)
            else -> b.setStatus(ExecutionStatus.FAILED).setReason(Reason.READ_FAILURE)
        }.build()
    }
}
