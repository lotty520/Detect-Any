package com.detectany.sdk.internal

import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.sdk.InstrumentTargets.Endpoint
import com.detectany.sdk.InstrumentTargets.EndpointReader
import java.io.IOException
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicReference

/** One active host call per process. A late worker holds its slot and cannot publish into another scan. */
internal object EndpointWindow {
    private val unavailable = Endpoint(Quality.QUALITY_UNAVAILABLE, Transport.TRANSPORT_NONE)
    private val active = AtomicReference<FutureTask<Endpoint>?>()
    // Bridge the gap between result publication and the worker waiting for its next task.
    private val worker = ThreadPoolExecutor(1, 1, 10, TimeUnit.SECONDS, ArrayBlockingQueue(1),
        ThreadFactory { task -> Thread(task, "collector-local-endpoint").apply { isDaemon = true } })
        .apply { allowCoreThreadTimeOut(true) }

    fun observe(reader: EndpointReader?, permitted: () -> Boolean, budgetMs: Int = 300): Endpoint {
        if (reader == null || budgetMs <= 0) return unavailable
        try {
            if (!permitted()) return unavailable
        } catch (_: SecurityException) {
            return unavailable
        }
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
        val start = System.nanoTime()
        val budget = TimeUnit.MILLISECONDS.toNanos(budgetMs.toLong())
        val task = FutureTask(Callable {
            if (!permitted() || Thread.currentThread().isInterrupted ||
                System.nanoTime() - start >= budget) unavailable
            else requireNotNull(reader.read(budgetMs))
        })
        if (!active.compareAndSet(null, task)) return unavailable
        try {
            worker.execute {
                try {
                    task.run()
                } finally {
                    active.compareAndSet(task, null)
                }
            }
        } catch (_: RejectedExecutionException) {
            active.compareAndSet(task, null)
            return unavailable
        }
        return try {
            val value = task.get(budget - (System.nanoTime() - start), TimeUnit.NANOSECONDS)
            if (System.nanoTime() - start < budget && permitted()) value else unavailable
        } catch (_: SecurityException) {
            unavailable
        } catch (_: TimeoutException) {
            unavailable
        } catch (e: ExecutionException) {
            when (e.cause) {
                is IOException, is SecurityException, is TimeoutException, is InterruptedException -> unavailable
                is CancellationException -> throw CancellationException()
                is Exception -> throw IllegalArgumentException("Invalid host observation")
                else -> throw e
            }
        } finally {
            // On cancellation the reader may ignore interruption. Only its worker can
            // release the slot then. A completed read can hand off immediately.
            if (!task.cancel(true)) active.compareAndSet(task, null)
        }
    }
}
