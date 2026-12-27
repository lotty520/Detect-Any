package com.detectany.sdk

import com.detectany.collector.BoundedRunner
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.v1.SessionGrant
import com.detectany.sdk.internal.CollectionFailure
import com.detectany.sdk.internal.DeviceCollector
import com.google.protobuf.ByteString
import com.google.protobuf.InvalidProtocolBufferException
import java.security.MessageDigest
import java.util.concurrent.Semaphore

/**
 * Android quick v1. Create once per approved local v26 snapshot. Never use frame data as configuration.
 * The host authenticates the grant separately and supplies trusted time in milliseconds.
 */
class QuickCollectorSdk(paths: List<String>, keys: List<String>, private val condition: String) : AutoCloseable {
    companion object {
        /** Expand the four approved property targets in the same order as the L2 paired reads. */
        @JvmStatic
        fun v26(paths: List<String>, targets: List<String>, condition: String): QuickCollectorSdk {
            require(targets.size == 4)
            return QuickCollectorSdk(paths, AndroidFullReaders.quickKeys(targets), condition)
        }
    }

    enum class Status { OK, REJECTED, DUPLICATE, BUSY, CLOSED, TIMEOUT, CANCELLED, UNAVAILABLE }
    class Result internal constructor(val status: Status, val request: ByteString? = null)

    private val files = snapshot(paths, 4)
    private val properties = snapshot(keys, 17)

    init {
        // Only a local configuration check. Never include this digest or its inputs in a request.
        val ordered = files + properties + condition
        require(ordered.all { s -> s.length in 1..1024 && s.all { it.code in 32..126 } })
        val digest = MessageDigest.getInstance("SHA-256").digest(ordered.joinToString("\u0000").toByteArray())
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } ==
            "e6022687827398e2e615e0a294424f495307c4767e55c7ca78176caad699ffda")
    }

    private fun snapshot(values: List<String>, count: Int): List<String> {
        require(values.size == count)
        return List(count) { values[it] }
    }

    private val runner = BoundedRunner()
    private val callers = Semaphore(2)
    private val window = ScanWindow()
    @Volatile private var closed = false

    /** One local worker-thread scan. The host retains control over the returned envelope. */
    fun collectLocal(): LocalCollection<Status> {
        val round = LocalRound(AndroidQuickV1.VERSION, AndroidQuickV1.ITEMS)
        val start = System.nanoTime()
        val result = collect(round.id, round.grant, round.frame, round.grant.issuedAtMs, round.window)
        val elapsed = (System.nanoTime() - start) / 1000L
        return round.finish(result.status, result.request, elapsed)
    }

    /** Blocking worker call. On success retain the exact request for transport retries. */
    fun collect(requestId: ByteString, authorized: SessionGrant, response: ByteArray, nowMs: Long): Result =
        collect(requestId, authorized, response, nowMs, window)

    private fun collect(requestId: ByteString, authorized: SessionGrant, response: ByteArray,
                        nowMs: Long, claims: ScanWindow): Result {
        if (closed) return Result(Status.CLOSED)
        if (authorized.itemsCount != 4 || requestId.size() != 16) return Result(Status.REJECTED)
        if (!callers.tryAcquire()) return Result(Status.BUSY)
        return try {
            val collector = DeviceCollector(authorized, files, properties, condition, runner) {
                if (closed) throw Refused(Status.CLOSED)
                if (Thread.currentThread().isInterrupted) throw InterruptedException()
                claims.claim(authorized.scanId, authorized.expiresAtMs, nowMs)
            }
            val bytes = collector.collectRequest(requestId, response, nowMs)
            if (closed) Result(Status.CLOSED) else Result(Status.OK, ByteString.copyFrom(bytes))
        } catch (e: Refused) {
            Result(e.status)
        } catch (_: IllegalArgumentException) {
            Result(Status.REJECTED)
        } catch (e: CollectionFailure) {
            Result(when (e.state) {
                BoundedRunner.State.BUSY -> Status.BUSY
                BoundedRunner.State.TIMEOUT -> Status.TIMEOUT
                BoundedRunner.State.CANCELLED -> Status.CANCELLED
                else -> Status.UNAVAILABLE
            })
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            Result(Status.CANCELLED)
        } catch (_: InvalidProtocolBufferException) {
            Result(Status.UNAVAILABLE)
        } catch (_: LinkageError) {
            Result(Status.UNAVAILABLE)
        } finally {
            callers.release()
        }
    }

    override fun close() {
        closed = true
        runner.close()
    }
}

internal class Refused(val status: QuickCollectorSdk.Status) : RuntimeException()

/** Retain only scan IDs and expiries. A consumed scan stays consumed even if JNI fails. */
internal class ScanWindow {
    private val expiry = mutableMapOf<ByteString, Long>()
    private var latest = 0L

    @Synchronized fun claim(id: ByteString, expiresAt: Long, now: Long) {
        if (now < latest || now >= expiresAt) throw Refused(QuickCollectorSdk.Status.REJECTED)
        latest = now
        expiry.entries.removeAll { it.value <= now }
        if (id in expiry) throw Refused(QuickCollectorSdk.Status.DUPLICATE)
        if (expiry.size >= 64) throw Refused(QuickCollectorSdk.Status.BUSY)
        expiry[id] = expiresAt
    }
}
