package com.detectany.sources.radio

import com.detectany.sources.Access
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CancellationException

/** Captures one platform result without storing the exception or attempting another read. */
internal class PlatformValue<out T>(val state: Access, val value: T?) {
    fun get(): T? = when (state) {
        Access.RESTRICTED -> throw SecurityException()
        Access.UNAVAILABLE -> throw IOException("Unavailable source")
        else -> value
    }
}

internal fun <T> observe(checkpoint: () -> Unit, read: () -> T?): PlatformValue<T> {
    checkpoint()
    val item = try {
        val value = read()
        PlatformValue(if (value == null) Access.UNKNOWN else Access.AVAILABLE, value)
    } catch (e: CancellationException) {
        throw e
    } catch (e: InterruptedIOException) {
        throw e
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
        throw e
    } catch (_: SecurityException) {
        PlatformValue(Access.RESTRICTED, null)
    } catch (_: IOException) {
        PlatformValue(Access.UNAVAILABLE, null)
    } catch (_: UnsupportedOperationException) {
        PlatformValue(Access.UNAVAILABLE, null)
    } catch (_: IllegalStateException) {
        PlatformValue(Access.UNKNOWN, null)
    } catch (_: IllegalArgumentException) {
        PlatformValue(Access.UNKNOWN, null)
    }
    checkpoint()
    return item
}
