package com.detectany.app

import com.detectany.core.engine.DetectionEngine
import com.detectany.feature.report.EnvironmentGroup

@Suppress("UNUSED_PARAMETER")
internal object IdentityDebug {
    fun install(app: DetectAnyApp) = Unit
    fun card(report: DetectionEngine.ScanReport): EnvironmentGroup? = null
}
