package com.detectany.compat.platform

import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * 纯 JVM 模块的 API 等级守卫（2026-12-15 审计返修）。
 *
 * core、data 下的各模块以及 feature/report、compat/platform 是 kotlin("jvm") 模块：Android lint 不产报告，
 * `lint.checkDependencies` 也管不到。引用 API 26+ 的 JDK 类只会在 minSdk 24/25 设备上以
 * NoClassDefFoundError 暴露（2026-12-14 的 java.util.Base64 即如此，主机与 lint 均不报）。
 * Android library / application 模块由 NewApi lint 把关，不在本守卫范围。
 */
class JvmModuleApiGuardTest {

    /** minSdk 24 之上才有的 JDK API（本仓库出现过或容易误用的）。 */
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
        assertTrue(offenders.isEmpty(), "纯 JVM 模块引用了 minSdk 24 没有的 JDK API：\n" + offenders.joinToString("\n"))
    }

    /** 向上找到仓库根；Gradle 测试任务的工作目录是模块目录。 */
    private fun repoRoot(): File {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null && !File(dir, "settings.gradle.kts").isFile) dir = dir.parentFile
        return requireNotNull(dir) { "cannot locate repo root from ${System.getProperty("user.dir")}" }
    }

    /** 纯 JVM 模块：build 脚本不含 com.android.* 插件。 */
    private fun jvmModules(repo: File): List<File> = repo.walkTopDown()
        .onEnter { it.name != "build" && !it.name.startsWith(".") }
        .filter { it.isFile && it.name == "build.gradle.kts" }
        .map { it.parentFile }
        .filterNot { File(it, "build.gradle.kts").readText().contains("com.android.") }
        .toList()
}
