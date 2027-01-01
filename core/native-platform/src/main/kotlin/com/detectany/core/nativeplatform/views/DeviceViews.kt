package com.detectany.core.nativeplatform.views

object DeviceViews {
    fun instrumentationName(): String? = runCatching {
        val at = Class.forName("android.app.ActivityThread").getMethod("currentActivityThread").invoke(null)
            ?: return@runCatching null
        val field = at.javaClass.getDeclaredField("mInstrumentation")
        field.isAccessible = true
        (field.get(at) as? android.app.Instrumentation)?.javaClass?.name
    }.getOrNull()

}
