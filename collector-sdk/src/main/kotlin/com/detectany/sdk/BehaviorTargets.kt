package com.detectany.sdk

import java.security.MessageDigest
import java.util.Collections

/** Only this pinned v26 local profile can reach the native calls. Never accept wire parameters. */
class BehaviorTargets(
    internal val first: Long, internal val second: Long,
    internal val command: Long, internal val expected: Long, internal val option: Long,
    internal val key: String, internal val descriptor: String, internal val control: String,
    labels: List<String>, paths: List<String>,
) {
    private fun copy(input: List<String>): List<String> {
        require(input.size == 3)
        return Collections.unmodifiableList(List(3) { input[it] })
    }
    internal val labels = copy(labels)
    internal val paths = copy(paths)

    init {
        val ordered = listOf(first, second, command, expected, option).map { it.toString() } +
            listOf(key, descriptor, control) + this.labels + this.paths
        require(ordered.all { s -> s.length in 1..255 && s.all { it.code in 32..126 } })
        val digest = MessageDigest.getInstance("SHA-256").digest(ordered.joinToString("\u0000").toByteArray())
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } ==
            "f3d0608ead7f8fbb9ae54e64a5a9d07ec1998d4169c2eea72c21ed2fb9639063")
    }
}
