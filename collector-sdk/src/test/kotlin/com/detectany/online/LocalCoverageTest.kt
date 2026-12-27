package com.detectany.online

import com.detectany.fixture.OnlineFullSample
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.FullAvailability
import com.detectany.protocol.endpointtrial.*
import com.detectany.protocol.memorytrial.MemorySample
import com.detectany.protocol.memorytrial.Visibility
import com.detectany.protocol.mounttrial.*
import com.detectany.protocol.platformtrial.*
import com.detectany.protocol.runtimetrial.*
import com.detectany.protocol.v1.ExecutionStatus
import com.detectany.protocol.v1.Progress
import com.detectany.protocol.v1.Reason
import com.detectany.sdk.AndroidFullReaders
import com.google.protobuf.ByteString
import com.google.protobuf.MessageLite
import org.junit.Assert.*
import org.junit.Test

class LocalCoverageTest {
    @Test fun traceIsOneShotAndDoesNotEmitRawValuesOrErrorText() {
        val trace = LocalCoverage()
        val frame = OnlineFullSample.frame(true, true).toBuilder()
        for ((index, block) in frame.blocksList.toList().withIndex()) {
            if (block.hasPayload()) continue
            val failed = block.itemId == 3
            frame.setBlocks(index, block.toBuilder()
                .setStatus(if (failed) ExecutionStatus.FAILED else ExecutionStatus.PERMISSION_DENIED)
                .setReason(if (failed) Reason.READ_FAILURE else Reason.ACCESS_DENIED)
                .setCoverage(block.coverage.toBuilder().setAttempted(1).setProgress(Progress.FINISHED)))
        }
        val decoded = CollectionDecoder.onlineFull(frame.build().toByteArray())
        repeat(2) { round ->
            for (item in AndroidOnlineV2.ITEMS) {
                val id = item.itemId
                if (id in decoded.samples) trace.measure(id) { "private" }
                else {
                    val failure = when (id) {
                        3 -> AndroidFullReaders.MissingPropertyAreas()
                        else -> SecurityException("private")
                    }
                    assertSame(failure,assertThrows(Exception::class.java) {
                        trace.measure(id) { throw failure }
                    })
                }
            }
            val lines = trace.lines(round + 1, decoded)
            assertEquals(12, lines.size)
            assertTrue(lines.first().endsWith("status=OK resolved=33/33 gaps=NONE"))
            assertTrue(lines[1].endsWith("status=PERMISSION_DENIED resolved=NA gaps=ACCESS_DENIED"))
            assertTrue(lines[2].endsWith("status=FAILED resolved=NA gaps=PROPERTY_AREAS_UNAVAILABLE"))
            assertTrue(lines.last().endsWith("status=PARTIAL resolved=1/3 gaps=SIGNATURE_UNCONFIGURED=1,DEX_UNCONFIGURED=1"))
            assertTrue(lines.none { it.contains("private") || it.contains("Exception") })
            assertThrows(IllegalStateException::class.java) { trace.lines(round + 1, decoded) }
        }
    }

    @Test fun independentGapTotalsAgreeWithApprovedSubItems() {
        val trace = LocalCoverage()
        fun verify(sample: MessageLite, expected: Map<String, Int>) {
            val count = FullAvailability.of(sample)
            assertEquals(expected, trace.gaps(sample))
            assertEquals(count.planned - count.resolved, expected.values.sum())
        }
        verify(FullPaths.newBuilder().setStates(ByteString.copyFrom(byteArrayOf(1,1,0,2))).build(),
            mapOf("PATH_DENIED" to 2, "PATH_FAILED" to 1))
        verify(MountLayout.newBuilder().setRound(MountRound.newBuilder().setCaState(CaState.CA_INCOMPLETE)
            .setSample(MountSample.newBuilder().setView(MountView.VIEW_COMPLETE))).build(), mapOf("CERTIFICATES" to 1))
        verify(FullProperties.newBuilder().addPairs(0).addPairs(1).setBoot(1).build(), mapOf("PROPERTY_PAIRS" to 1))
        verify(EndpointSample.newBuilder().setTable(UnixTable.RESTRICTED).addFiles(FileState.INACCESSIBLE).build(),
            mapOf("TABLE_RESTRICTED" to 1, "ENDPOINT_FILES" to 1))
        verify(MemorySample.newBuilder().setMappings(1).setLoaders(1).setVisibility(Visibility.VISIBLE).build(),
            mapOf("SMAPS_NOT_READ" to 1))
        verify(IntegritySample.newBuilder().addEntries(Entry.ENTRY_UNAVAILABLE).build(),
            mapOf("ENTRIES" to 1, "RELOCATIONS" to 1))
        verify(BehaviorSample.newBuilder().setFailed(true).build(), mapOf("BEHAVIOR_READ" to 10))
        verify(InstrumentSample.newBuilder().addAllQuality(List(5) { Quality.QUALITY_OK })
            .addQuality(Quality.QUALITY_NOT_PLANNED).build(), emptyMap())
        verify(VirtualSample.newBuilder().setProfile(Profile.PROFILE_UNKNOWN).setSensors(true).build(),
            mapOf("PROFILE" to 1))
        verify(PostureSample.newBuilder().setIncomplete(true).setTelephony(Reading.READING_NO)
            .setPresent(Reading.READING_YES).build(), mapOf("NETWORK" to 1))
        verify(ScreenSample.newBuilder().setRecording(Recording.RECORDING_NOT_VISIBLE).setDisplay(Access.ACCESS_COMPLETE)
            .setInput(Input.INPUT_NONE).setEndpoint(Access.ACCESS_COMPLETE).setTouchUnavailable(true).build(),
            mapOf("TOUCH" to 1, "HISTORY" to 1))
        verify(GuardSample.newBuilder().setSignature(Baseline.BASELINE_NOT_CONFIGURED).setDex(Baseline.BASELINE_EQUAL)
            .setTraced(Reading.READING_UNKNOWN).build(), mapOf("SIGNATURE_UNCONFIGURED" to 1, "TRACE" to 1))
    }
}
