package com.detectany.compat.platform

import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Check JVM-only modules that Android lint cannot inspect for unsupported JDK calls.
 */
class JvmModuleApiGuardTest {

    /** Known APIs introduced after API 24. */
    private val forbidden = listOf(
        "java.util.Base64" to "API 26",
        "java.time." to "API 26",
        "java.nio.file." to "API 26",
        """\b(List|Set|Map)\.of\(""" to "API 30",
    ).map { (pattern, api) -> Regex(pattern) to api }

    @Test
    fun jvmModulesDoNotReferenceJdkApisNewerThanMinSdk24() {
        val repo = repoRoot()
        val offenders = jvmModules(repo).flatMap { module ->
            File(module, "src/main").walkTopDown()
                .filter { it.isFile && it.extension in setOf("kt", "java") }
                .flatMap { file ->
                    file.readLines().flatMapIndexed { index, line ->
                        forbidden.filter { it.first.containsMatchIn(line) }.map { (pattern, api) ->
                            "${file.path}:${index + 1}  [$api]  ${line.trim()}  (matched /${pattern.pattern}/)"
                        }
                    }
                }
        }
        assertTrue(offenders.isEmpty(), "JVM modules reference JDK APIs unavailable on API 24:\n" + offenders.joinToString("\n"))
    }

    /** Gradle starts tests in a module directory. Walk up to the root. */
    private fun repoRoot(): File {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null && !File(dir, "settings.gradle.kts").isFile) dir = dir.parentFile
        return requireNotNull(dir) { "cannot locate repo root from ${System.getProperty("user.dir")}" }
    }

    /** Exclude modules that apply Android plugins. */
    private fun jvmModules(repo: File): List<File> = repo.walkTopDown()
        .onEnter { it.name != "build" && !it.name.startsWith(".") }
        .filter { it.isFile && it.name == "build.gradle.kts" }
        .map { it.parentFile }
        .filterNot { File(it, "build.gradle.kts").readText().contains("com.android.") }
        .toList()
}
