package com.detectany.online

import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.FullAvailability
import com.detectany.protocol.endpointtrial.*
import com.detectany.protocol.memorytrial.MemorySample
import com.detectany.protocol.memorytrial.Visibility
import com.detectany.protocol.mounttrial.CaState
import com.detectany.protocol.mounttrial.MountLayout
import com.detectany.protocol.mounttrial.MountView
import com.detectany.protocol.platformtrial.*
import com.detectany.protocol.runtimetrial.*
import com.detectany.protocol.v1.ExecutionStatus
import com.detectany.sdk.AndroidFullReaders
import com.google.protobuf.MessageLite
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

/** Test-only. Never retain samples, exceptions, raw readings or scan identifiers. */
internal class LocalCoverage {
    private data class Timing(val micros: Long, val error: String?)
    private val timings = ConcurrentHashMap<Int, Timing>()

    fun <T> measure(id: Int, read: () -> T): T {
        val start = System.nanoTime()
        var error: String? = null
        try {
            return read()
        } catch (failure: Throwable) {
            error = when (failure) {
                is AndroidFullReaders.MissingPropertyAreas -> "PROPERTY_AREAS_UNAVAILABLE"
                is AndroidFullReaders.MissingPropertyList -> "PROPERTY_LIST_EMPTY"
                is SecurityException -> "ACCESS_DENIED"
                is IOException -> "IO_FAILURE"
                is InterruptedException -> "INTERRUPTED"
                is LinkageError -> "LINKAGE_FAILURE"
                is IllegalArgumentException -> "INVALID_INPUT"
                is IllegalStateException -> "INVALID_STATE"
                else -> "READER_FAILURE"
            }
            throw failure
        } finally {
            val elapsed = (System.nanoTime() - start) / 1000
            check(timings.putIfAbsent(id, Timing(elapsed, error)) == null)
        }
    }

    fun lines(round: Int, decoded: CollectionDecoder.Decoded): List<String> {
        check(decoded.envelope.plan == AndroidOnlineV2.VERSION)
        check(timings.keys == AndroidOnlineV2.ITEMS.map { it.itemId }.toSet())
        return decoded.envelope.blocksList.map { block ->
            val id = block.itemId
            val timing = checkNotNull(timings.remove(id))
            val prefix = "L2 item=$id round=$round readUs=${timing.micros}"
            val sample = decoded.samples[id]
            if (sample == null) {
                check(!block.hasPayload() && block.status != ExecutionStatus.OK)
                val cause = timing.error ?: "ASSEMBLY_FAILURE"
                "$prefix status=${block.status.name} resolved=NA gaps=$cause"
            } else {
                check(timing.error == null && block.hasPayload())
                val counts = FullAvailability.of(sample)
                val missing = gaps(sample)
                check(missing.values.sum() == counts.planned - counts.resolved) { "Coverage mismatch at item $id" }
                val summary = missing.entries.joinToString(",") { "${it.key}=${it.value}" }.ifEmpty { "NONE" }
                "$prefix status=${counts.status.name} resolved=${counts.resolved}/${counts.planned} gaps=$summary"
            }
        }
    }

    /** Report only which checks lacked readings. No target index or finding is included. */
    internal fun gaps(v: MessageLite): Map<String, Int> {
        val gaps = linkedMapOf<String, Int>()
        fun missing(name: String, count: Int) {
            if (count > 0) gaps[name] = count
        }
        fun gap(name: String, absent: Boolean) = missing(name, if (absent) 1 else 0)
        fun baseline(name: String, value: Baseline) {
            when (value) {
                Baseline.BASELINE_EQUAL, Baseline.BASELINE_DIFFERENT -> Unit
                Baseline.BASELINE_NOT_CONFIGURED -> missing(name + "_UNCONFIGURED", 1)
                else -> missing(name + "_UNAVAILABLE", 1)
            }
        }
        when (v) {
            is FullPaths -> {
                missing("PATH_DENIED", v.states.count { it.toInt() and 7 == 1 })
                missing("PATH_FAILED", v.states.count { it.toInt() and 7 == 0 })
            }
            is MountLayout -> {
                gap("MOUNT_VIEW", v.round.sample.view != MountView.VIEW_COMPLETE)
                gap("CERTIFICATES", v.round.caState != CaState.CA_COMPLETE)
            }
            is FullProperties -> {
                gap("PROPERTY_AREAS_UNAVAILABLE", v.hasAreasAvailable() && !v.areasAvailable)
                missing("PROPERTY_PAIRS", v.pairsList.count { it == 0 })
                gap("BOOT", v.boot == 0)
            }
            is EndpointSample -> {
                gap("TABLE_RESTRICTED", v.table == UnixTable.RESTRICTED)
                gap("TABLE_UNAVAILABLE", v.table != UnixTable.READ && v.table != UnixTable.RESTRICTED)
                missing("ENDPOINT_FILES", v.filesList.count { it == FileState.INACCESSIBLE })
            }
            is MemorySample -> {
                gap("MAPPINGS", v.mappings == 0)
                gap("LOADERS", v.loaders == 0)
                gap("SMAPS_NOT_READ", !v.smapsRead)
                gap("VISIBILITY", v.visibility != Visibility.VISIBLE && v.visibility != Visibility.INVISIBLE)
            }
            is IntegritySample -> {
                missing("ENTRIES", v.entriesList.count { it == Entry.ENTRY_UNAVAILABLE })
                gap("RELOCATIONS", !v.relocations)
            }
            is BehaviorSample -> if (v.failed) missing("BEHAVIOR_READ", 10) else {
                gap("CHANNEL", v.channel != Channel.CHANNEL_COMPLETE)
                gap("REPLY", v.reply != Reply.REPLY_MATCH && v.reply != Reply.REPLY_DIFFERENT)
                gap("LEGACY", v.legacy != Legacy.LEGACY_DEFAULT && v.legacy != Legacy.LEGACY_OTHER)
                gap("BRIDGE", v.bridge != Bridge.BRIDGE_CLEAR && v.bridge != Bridge.BRIDGE_STICKY)
                missing("LABELS", 3 - v.labelsList.count { it != Label.LABEL_UNAVAILABLE })
                missing("COMPARISONS", 3 - v.comparisonsList.count { it != Comparison.COMPARISON_UNAVAILABLE })
            }
            is InstrumentSample -> missing("PASSIVE_READS", 5 - v.qualityList.take(5).count { it == Quality.QUALITY_OK })
            is VirtualSample -> {
                gap("PROFILE", v.profile == Profile.PROFILE_UNKNOWN)
                gap("SENSOR_SERVICE", !v.sensors)
            }
            is PostureSample -> {
                gap("NETWORK", v.incomplete || v.vpn == Reading.READING_UNKNOWN)
                gap("TELEPHONY", v.telephony == Reading.READING_UNKNOWN)
                gap("BATTERY", v.present == Reading.READING_UNKNOWN)
            }
            is ScreenSample -> {
                gap("RECORDING", v.recording != Recording.RECORDING_VISIBLE && v.recording != Recording.RECORDING_NOT_VISIBLE)
                gap("DISPLAY", v.display != Access.ACCESS_COMPLETE)
                gap("INPUT", v.input != Input.INPUT_PRESENT && v.input != Input.INPUT_NONE)
                gap("SCREEN_ENDPOINT", v.endpoint != Access.ACCESS_COMPLETE)
                gap("TOUCH", v.touchUnavailable)
                gap("DEBUG", v.debugUnavailable)
                gap("HISTORY", v.history != History.HISTORY_ACTIVE)
            }
            is GuardSample -> {
                baseline("SIGNATURE", v.signature)
                baseline("DEX", v.dex)
                gap("TRACE", v.traced == Reading.READING_UNKNOWN)
            }
            else -> error("Unregistered sample")
        }
        return gaps
    }
}
