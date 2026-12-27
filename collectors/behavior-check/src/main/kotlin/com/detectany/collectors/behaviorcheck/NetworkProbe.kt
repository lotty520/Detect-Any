package com.detectany.collectors.behaviorcheck

import android.content.Context
import com.detectany.core.nativeplatform.views.networkView

internal fun networkEvidence(context: Context) = networkView(context)
internal fun configuredProxy(host: String?, port: String?) =
    com.detectany.core.nativeplatform.views.configuredProxy(host, port)
internal fun globalProxyConfigured(setting: String?) =
    com.detectany.core.nativeplatform.views.globalProxyConfigured(setting)
internal fun platformProxy(host: String?, port: Int, hasPac: Boolean, source: ProxySource) =
    com.detectany.core.nativeplatform.views.platformProxy(host, port, hasPac, source)
internal fun processProxies(property: (String) -> String?) =
    com.detectany.core.nativeplatform.views.processProxies(property)
