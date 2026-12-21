package com.detectany.core.nativeplatform

/**
 * Select property callbacks or the legacy interface by platform capability.
 */
object PropJni {
    init { NativePlatform.ensureLoaded() }

    /** Enumerate key-value pairs. */
    external fun propList(): Array<String>

    /** Return null for absent keys and flag values that fill the legacy buffer. */
    external fun propGet(key: String): String?
}

/** Preserve truncation information with the property value. */
class SystemPropertiesBridge {
    data class PropValue(val key: String, val value: String, val possiblyTruncated: Boolean)

    fun get(key: String): PropValue? {
        val v = PropJni.propGet(key) ?: return null
        return PropValue(key, v, possiblyTruncated = v.length >= PROP_VALUE_MAX - 1)
    }

    fun list(): Map<String, String> = PropJni.propList().associate { line ->
        val idx = line.indexOf('=')
        if (idx <= 0) line to "" else line.substring(0, idx) to line.substring(idx + 1)
    }

    companion object {
        const val PROP_VALUE_MAX = 92
    }
}
