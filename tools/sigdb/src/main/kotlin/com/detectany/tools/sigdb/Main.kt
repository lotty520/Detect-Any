package com.detectany.tools.sigdb

import kotlin.system.exitProcess

/**
 * Desktop entry point for SigdbTool. Excluded from the APK.
 */
fun main(args: Array<String>) {
    exitProcess(SigdbTool.run(args.toList()))
}
