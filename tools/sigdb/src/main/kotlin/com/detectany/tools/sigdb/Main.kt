package com.detectany.tools.sigdb

import kotlin.system.exitProcess

/**
 * 特征库热更新工具的入口；实现见 [SigdbTool]。日常经 scripts/sigdb.sh 调用。
 * 桌面 JVM 用，不进 APK。
 */
fun main(args: Array<String>) {
    exitProcess(SigdbTool.run(args.toList()))
}
