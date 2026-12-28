package com.detectany.app

/** Test host only. The SDK's inner timer excludes local authorization and finish(). */
internal class SdkTiming(
    private val cpu: (() -> Long)? = null,
    private val clock: () -> Long = System::nanoTime,
) {
    data class Attempt<T>(val value: T?, val elapsedUs: Long, val totalUs: Long, val failure: String?,
                          val cpuUs: Long?)

    fun <T : Any> measure(started: Long? = null, call: () -> T): Attempt<T> {
        val before = clock()
        val cpuStart = cpu?.invoke()?.also { check(it >= 0) }
        var failure: String? = null
        val result = try {
            call()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            failure = "CANCELLED"
            null
        } catch (_: SecurityException) {
            failure = "REJECTED"
            null
        } catch (_: RuntimeException) {
            failure = "EXCEPTION"
            null
        } catch (_: LinkageError) {
            failure = "LINKAGE"
            null
        }
        val cpuEnd = cpu?.invoke()
        val end = clock()
        check(end >= before && (started == null || started <= before))
        val cpuUs = cpuStart?.let {
            check(cpuEnd != null && cpuEnd >= it)
            (cpuEnd - it) / 1000
        }
        return Attempt(result, (end - before) / 1000, (end - (started ?: before)) / 1000, failure, cpuUs)
    }
}
