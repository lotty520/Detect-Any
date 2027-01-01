package com.detectany.sources.radio

import android.annotation.TargetApi
import android.os.Build
import java.io.File
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files

internal fun supplyEmpty(directory: File, api: Int = Build.VERSION.SDK_INT): Boolean? =
    if (api >= 26) SupplyDirectory26.empty(directory) else directory.list()?.isEmpty()

// Keep java.nio.file references outside the Android 7 path.
@TargetApi(26)
internal object SupplyDirectory26 {
    fun empty(directory: File): Boolean = checked {
        Files.newDirectoryStream(directory.toPath()).use { !it.iterator().hasNext() }
    }

    internal fun checked(read: () -> Boolean): Boolean = try {
        read()
    } catch (_: AccessDeniedException) {
        throw SecurityException()
    } catch (e: DirectoryIteratorException) {
        val failure = e.cause
        if (failure is AccessDeniedException) throw SecurityException()
        throw failure ?: IOException()
    }
}
