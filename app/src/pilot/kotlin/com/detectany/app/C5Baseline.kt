package com.detectany.app

/** Test-only. Never include the baseline or observations in assertion diagnostics. */
internal object C5Baseline {
    private val row = Regex("""app(\.[a-zA-Z0-9_-]+)+:[ABC]""")

    fun verify(raw: String?, configured: Boolean, observed: Set<String>) {
        require(configured && !raw.isNullOrBlank()) { "Missing C5 configuration" }
        val expected = raw.split(',')
        require(expected.size == 3 && expected.all(row::matches) &&
            expected.map { it.substringBefore(':') }.distinct().size == 3) { "Invalid C5 baseline" }
        check(observed.containsAll(expected)) { "C5 baseline mismatch" }
    }
}
