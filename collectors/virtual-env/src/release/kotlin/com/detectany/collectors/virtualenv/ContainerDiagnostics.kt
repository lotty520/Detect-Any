package com.detectany.collectors.virtualenv

import android.content.Context
import com.detectany.core.model.Finding

/** No extra Android reads or diagnostics in the production variant. */
internal object ContainerDiagnostics {
    @Suppress("UNUSED_PARAMETER")
    fun runtime(context: Context, tier: com.detectany.core.model.ScanTier): Map<String, String> = emptyMap()

    @Suppress("UNUSED_PARAMETER")
    fun collect(context: Context, input: ContainerInputs, baseline: List<Finding>): Map<String, String> = emptyMap()
}
