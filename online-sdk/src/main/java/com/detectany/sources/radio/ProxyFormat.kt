package com.detectany.sources.radio

enum class ProxySource { HTTP, HTTPS, SOCKS, DEFAULT, LINK, PAC, GLOBAL }

fun configuredProxy(host: String?, port: String?): Boolean {
    val value = host?.trim().orEmpty()
    if (value.isEmpty() || value.equals("none", true) || value.equals("null", true) || value == ":0" ||
        value.any { it.isWhitespace() || it == '/' || it == '@' }) return false
    // Java properties can use a default port, but an explicit invalid port disables the observation.
    if (port == null) return true
    val number = port.trim()
    return number.length in 1..5 && number.all { it in '0'..'9' } && number.toInt() in 1..65535
}

fun globalProxyConfigured(setting: String?): Boolean {
    val endpoint = setting?.substringBefore(',')?.trim().orEmpty()
    val host = endpoint.substringBeforeLast(':', "")
    if (':' in host && !(host.startsWith('[') && host.endsWith(']'))) return false
    return configuredProxy(host, endpoint.substringAfterLast(':', ""))
}

fun platformProxy(host: String?, port: Int, hasPac: Boolean, source: ProxySource): ProxySource? = when {
    hasPac -> ProxySource.PAC
    configuredProxy(host, port.toString()) -> source
    else -> null
}

fun processProxies(property: (String) -> String?): Set<ProxySource> = buildSet {
    for ((source, prefix) in listOf(
        ProxySource.HTTP to "http.proxy", ProxySource.HTTPS to "https.proxy", ProxySource.SOCKS to "socksProxy",
    )) {
        if (configuredProxy(property(prefix + "Host"), property(prefix + "Port"))) add(source)
    }
}
