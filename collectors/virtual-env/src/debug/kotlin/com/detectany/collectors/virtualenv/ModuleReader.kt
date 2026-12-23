package com.detectany.collectors.virtualenv

import com.detectany.identity.*

internal object ModuleReader {
    // Resolved only when the SDK's own library is already loaded.
    external fun location(): String?

    fun collect(path: Read<String>, base: String?, splits: Array<String>?, directory: String?,
                budget: FactBudget): Read<ModuleFacts> {
        val ids = mutableMapOf<String, Int>()
        fun safe(s: String) = s.startsWith('/') && s.length in 2..4096 && s.none { it.isISOControl() } &&
            s.drop(1).split('/').none { it.isEmpty() || it == "." || it == ".." }
        fun ref(s: String?): Read<Int> = when {
            s == null -> Read.missing(ReadState.ABSENT)
            !safe(s) -> Read.missing(ReadState.ERROR)
            else -> Read.of(ids.getOrPut(s) { ids.size + 1 })
        }
        val baseRef = ref(base)
        val dirRef = ref(directory)
        val splitRefs = splits?.take(64).orEmpty().map { ref(it) }
        val raw = path.value
        val separator = raw?.indexOf("!/") ?: -1
        val layout = when {
            raw == null -> Read.missing(path.state)
            !safe(raw) || separator != raw.lastIndexOf("!/") -> Read.missing(ReadState.ERROR)
            separator >= 0 -> Read.of(Layout.APK_ENTRY)
            else -> Read.of(Layout.EXTRACTED)
        }
        val apk = layout.value == Layout.APK_ENTRY
        val container = layout.convert { ref(if (apk) raw?.substringBefore("!/") else raw?.substringBeforeLast('/')) }
        val entry = layout.convert { budget.text(if (apk) raw?.substringAfter("!/") else raw?.substringAfterLast('/')) }
        val state = when {
            (splits?.size ?: 0) > 64 -> ReadState.TRUNCATED
            baseRef.value == null -> baseRef.state
            !apk && dirRef.value == null -> dirRef.state
            splitRefs.any { it.value == null } -> ReadState.ERROR
            else -> layout.state
        }
        return Read.of(ModuleFacts(layout, entry, container, baseRef, splitRefs.mapNotNull { it.value }, dirRef, state))
    }
}
