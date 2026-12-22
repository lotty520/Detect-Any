package com.detectany.tools.sigdb

import com.detectany.data.signature.LocalAppLists
import java.io.File

/** Build-only entry point. Never include the source data in diagnostics or update envelopes. */
object LocalAppAssets {
    @JvmStatic fun main(args: Array<String>) {
        val (source, manifest, assets) = args.map(::File)
        val text = source.readText()
        val lists = try {
            LocalAppLists.parse(text)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid local risk-apps.json. Check schema version, package names and entries.")
        }
        manifest.parentFile.mkdirs()
        manifest.writeText(buildString {
            appendLine("""<manifest xmlns:android="http://schemas.android.com/apk/res/android">""")
            appendLine("  <queries>")
            for (pkg in lists.queries.sorted()) appendLine("""    <package android:name="$pkg" />""")
            appendLine("  </queries>")
            appendLine("</manifest>")
        })
        assets.mkdirs()
        assets.resolve("risk-apps.json").writeText(text)
    }
}
