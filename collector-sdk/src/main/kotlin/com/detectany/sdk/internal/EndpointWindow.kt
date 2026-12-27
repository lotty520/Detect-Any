package com.detectany.sdk.internal

import com.detectany.protocol.runtimetrial.Quality
import com.detectany.protocol.runtimetrial.Transport
import com.detectany.sdk.InstrumentTargets.Endpoint
import com.detectany.sdk.InstrumentTargets.EndpointReader
import java.io.IOException
import java.util.concurrent.*

/** One active host call per process. A late worker holds its slot and cannot publish into another scan. */
internal object EndpointWindow {
    private val unavailable = Endpoint(Quality.QUALITY_UNAVAILABLE, Transport.TRANSPORT_NONE)
    private val worker = ThreadPoolExecutor(0, 1, 10, TimeUnit.SECONDS, SynchronousQueue(),
        ThreadFactory { task -> Thread(task, "collector-local-endpoint").apply { isDaemon = true } })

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
        val task = try {
            worker.submit(Callable { reader.read(budgetMs) })
        } catch (_: RejectedExecutionException) {
            return unavailable
        }
        return try {
            val value = task.get(budget - (System.nanoTime() - start), TimeUnit.NANOSECONDS)
            if (System.nanoTime() - start < budget) value else unavailable
        } catch (_: TimeoutException) {
            unavailable
        } catch (e: ExecutionException) {
            when (e.cause) {
                is IOException, is SecurityException, is TimeoutException, is InterruptedException -> unavailable
                else -> throw e
            }
        } finally {
            task.cancel(true)
        }
    }
}
