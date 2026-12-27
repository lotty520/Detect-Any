package com.detectany.core.nativeplatform.views.screen

import java.io.IOException
import java.io.InputStream

enum class Access { COMPLETE, UNKNOWN, TRUNCATED, UNAVAILABLE, INSUFFICIENT, NOT_CONFIGURED }

data class Endpoints(val access: Access, val count: Int = 0)

object ScreenTable {
    const val BYTES = 256 * 1024
    const val LINES = 2048
    const val LINE = 2048
    private val columns = Regex("\\s+")

    fun read(allowed: Boolean, tool: String, open: () -> InputStream): Endpoints {
        if (!allowed) return Endpoints(Access.UNAVAILABLE)
        val socket = Regex("@" + Regex.escape(tool) + "_[^\\s\\u0000]+")
        return try {
            open().buffered().use { stream ->
                val row = StringBuilder()
                var lines = 0
                var hits = 0
                var bytes = 0
                while (true) {
                    val char = stream.read()
                    if (char < 0 && row.isEmpty()) break
                    if ((char >= 0 && ++bytes > BYTES) || lines >= LINES) return Endpoints(Access.TRUNCATED)
                    if (char < 0 || char == 10) {
                        val fields = row.toString().trimStart().split(columns, limit = 8)
                        if (fields.size == 8 && fields[0].endsWith(':') && fields[6].toLongOrNull() != null &&
                            socket.matches(fields[7])) hits++
                        lines++
                        row.clear()
                    } else {
                        if (row.length >= LINE) return Endpoints(Access.TRUNCATED)
                        row.append(char.toChar())
                    }
                }
                if (lines == 0) Endpoints(Access.UNKNOWN) else Endpoints(Access.COMPLETE, hits)
            }
        } catch (_: IOException) {
            Endpoints(Access.UNAVAILABLE)
        } catch (_: SecurityException) {
            Endpoints(Access.UNAVAILABLE)
        }
    }
}

enum class ServiceState { ENABLED, NOT_LISTED, UNKNOWN }

private val component = Regex("""([a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*+)/\.?[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*+""")

/** Parse the secure setting once. A malformed entry cannot negate a valid match. */
fun serviceStates(packages: List<String>, settings: String?): List<ServiceState> {
    if (settings.isNullOrBlank()) return List(packages.size) { ServiceState.UNKNOWN }
    val enabled = HashSet<String>()
    var fallback = ServiceState.NOT_LISTED
    for (entry in settings.splitToSequence(':')) {
        val match = component.matchEntire(entry)
        if (match == null) fallback = ServiceState.UNKNOWN
        else enabled.add(match.groupValues[1])
    }
    return packages.map { if (it in enabled) ServiceState.ENABLED else fallback }
}
