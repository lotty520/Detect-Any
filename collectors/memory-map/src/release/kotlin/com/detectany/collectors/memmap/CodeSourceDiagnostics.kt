package com.detectany.collectors.memmap

import com.detectany.core.model.ScanTier
import com.detectany.identity.SourceReview

@Suppress("UNUSED_PARAMETER")
internal object CodeSourceSession {
    fun token(tier: ScanTier): Any? = null
    fun inspect(token: Any?, review: SourceReview?): Map<String, String> = emptyMap()
}
