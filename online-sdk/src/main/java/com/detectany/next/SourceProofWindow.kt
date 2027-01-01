package com.detectany.next

import com.detectany.protocol.ObservationV4.*
import java.util.concurrent.*

/** A stuck platform call may outlive its round. Never queue new proof work behind it. */
class SourceProofWindow internal constructor(private val worker: Executor, private val nanoTime: () -> Long) {
    private companion object {
        val workers = ThreadPoolExecutor(0, 2, 10, TimeUnit.SECONDS, SynchronousQueue(),
            ThreadFactory { r -> Thread(r,"isolated-proof").apply { isDaemon = true } })
    }
    constructor() : this(workers,System::nanoTime)
    interface Source {
        fun read(challenge: ByteArray): List<ByteArray>
        fun cleanup()
    }

    private class Done(val phase: NextFrame.Phase, val proof: Reading, val at: Long)

    @Throws(InterruptedException::class)
    fun collect(token: String, round: ByteArray, observations: Map<Field,Reading>,
                port: Int?, access: Map<com.detectany.sources.Input,com.detectany.sources.Access>, source: Source, permitted: () -> Boolean): NextFrame.Frame {
        fun checkpoint() {
            if (Thread.currentThread().isInterrupted || !permitted()) throw InterruptedException()
        }
        checkpoint()
        val fields = observations.toMutableMap()
        require(fields[Field.ATTESTATION]?.rows?.isEmpty() != false)
        val challenge = com.detectany.sources.SourceFrame.challenge(token, round, fields, port, access)
        val absent = Reading(State.UNAVAILABLE, emptyList())
        fun unavailable(phase: NextFrame.Phase, elapsed: Long?): NextFrame.Frame {
            checkpoint()
            val state = if (phase == NextFrame.Phase.RESTRICTED) State.RESTRICTED else State.UNAVAILABLE
            fields[Field.ATTESTATION] = Reading(state, emptyList())
            return NextFrame.Frame(fields, port, NextFrame.Timing(phase,elapsed))
        }
        fun deadline() = unavailable(NextFrame.Phase.LOCAL_DEADLINE, NextFrame.BUDGET_NS)
        val task = FutureTask {
            checkpoint()
            val result = try {
                val chain = source.read(challenge)
                if (chain.isEmpty()) absent else {
                    require(chain.size <= Field.ATTESTATION.maxRows)
                    Reading(State.COMPLETE, chain.mapIndexed { i, bytes -> Row("chain:$i", bytes) })
                }
            } finally {
                challenge.fill(0)
                source.cleanup()
            }
            Done(if (result === absent) NextFrame.Phase.ABSENT else NextFrame.Phase.FINISHED, result, nanoTime())
        }
        val start = nanoTime()
        try {
            worker.execute(task)
            val left = NextFrame.BUDGET_NS - (nanoTime() - start)
            val result = task.get(maxOf(0L,left), TimeUnit.NANOSECONDS)
            checkpoint()
            val elapsed = result.at - start
            if (elapsed > NextFrame.BUDGET_NS) return deadline()
            fields[Field.ATTESTATION] = result.proof
            return NextFrame.Frame(fields,port,NextFrame.Timing(result.phase,elapsed))
        } catch (_: RejectedExecutionException) {
            challenge.fill(0)
            return unavailable(NextFrame.Phase.ERROR,null)
        } catch (_: TimeoutException) {
            return deadline()
        } catch (failure: ExecutionException) {
            val cause = failure.cause
            if (cause is InterruptedException) throw cause
            if (cause !is Exception) throw failure
            val elapsed = nanoTime() - start
            if (elapsed > NextFrame.BUDGET_NS) return deadline()
            val phase = if (cause is SecurityException) NextFrame.Phase.RESTRICTED else NextFrame.Phase.ERROR
            return unavailable(phase,elapsed)
        } finally {
            task.cancel(true)
        }
    }
}
