package com.detectany.data.signature

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding
import com.detectany.identity.ModuleFamily
import com.detectany.identity.ModuleRules

/** Verified against the independently generated 3.5.4.1018 shell. */
val hostingTemplate = ModuleRules(1, mapOf(
    "libDroidPluginEngineProtected.so" to ModuleFamily.ENGINE,
    "libjiagu_sdk_DroidPluginEngineProtected.so" to ModuleFamily.ENGINE,
    "libdocker-jni-1.5.so" to ModuleFamily.BRIDGE,
    "libdocker-jni-1.5_compat.so" to ModuleFamily.BRIDGE,
    "libsubstrate_compat.so" to ModuleFamily.SUPPORT,
    "libxInline.so" to ModuleFamily.SUPPORT,
    "libxInline_compat.so" to ModuleFamily.SUPPORT,
    "libbreakpad_native.so" to ModuleFamily.SUPPORT,
    "libffmpeg-avutil-55.so" to ModuleFamily.SUPPORT,
    "libffmpeg-swresample-2.so" to ModuleFamily.SUPPORT,
    "libffmpeg-native-lib.so" to ModuleFamily.SUPPORT,
))

// RI-FR-013: keep this independent of the virtual.* rule bonus.
val hostingEvidence = Finding(
    ruleId = "hosting.droidplugin",
    collector = CollectorId.C6_MEMORY_MAP,
    confidence = Confidence.C,
    category = Finding.Category.VIRTUAL_ENV,
    framework = null,
    detail = "Suspected DroidPlugin hosting. The engine and bridge share an installation separate from the app's own native library.",
)
