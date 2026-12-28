package com.detectany.core.nativeplatform

import com.detectany.core.nativeplatform.views.MountInfoParser
import com.detectany.core.nativeplatform.views.ProcessViews
import kotlin.test.*

class ProcViewParityTest {
    @Test fun mountFieldsAndOptionsSurviveOptionalColumnsAndEscapes() {
        val head = "19 3 8:21 / /mnt\\040here ro,nodev"
        val tail = "overlay /fixture\\011dir rw,lowerdir=/a\\,/b:/c,upperdir=/d"
        val expected = assertNotNull(MountInfoParser.parseLine("$head - $tail"))
        assertEquals("/mnt here", expected.mountPoint)
        assertEquals("/fixture\tdir", expected.source)
        assertEquals(listOf("rw","lowerdir=/a\\,/b:/c","upperdir=/d"), expected.superOpts)
        for (space in listOf(" ", "\t", "  ", " \t ")) {
            val left = "$head shared:1 master:2".replace(" ", space)
            val right = tail.replace(" ", space)
            assertEquals(expected, MountInfoParser.parseLine("$left - $right"))
        }
        assertNull(MountInfoParser.parseLine("19 3 8:21 / /mount - $tail"))
        assertNull(MountInfoParser.parseLine("$head - ext4 /fixture"))
        assertEquals(listOf("rw","context=with spaces"),
            MountInfoParser.parseLine("$head - ext4 /fixture rw,context=with spaces")?.superOpts)
    }

    @Test fun externalPathsMatchOriginalColumnSelection() {
        val whitespace = Regex("\\s+")
        val rows = mutableListOf("", "bad", "x", " x /data/local/test", "0-1  rx\t/storage/stub")
        for (perm in listOf("r--p", "r-xp", "rwxp", "x", "", "---s", "arbitrary")) {
            for (s in listOf(" ", "   ", "\t", "\t  ", "\u2003")) {
                for (path in listOf("/data/local/a", "/storage/x", "/other/x", "/sdcard/é", "")) {
                    rows.add("0ff-10A$s$perm$s 0000 00:00 0 $path ")
                }
            }
        }
        val reference = rows.mapNotNull { line ->
            val permissions = line.split(whitespace, limit = 3).getOrNull(1)
            if (permissions?.contains('x') != true) null
            else line.trim().substringAfterLast(' ', "").takeIf { path ->
                ProcessViews.EXTERNAL_PREFIXES.any { path.startsWith(it) }
            }
        }
        assertTrue(reference.isNotEmpty())
        assertEquals(reference, ProcessViews.externalExecPaths(rows).toList())
    }
}
