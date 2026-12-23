package com.detectany.collectors.virtualenv

import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ContainerDiagnosticsTest {
    private val self = "example.client"
    private val host = "example.privatehost"
    private val parent = "/data/user/0/$self"
    private val base = "/data/app/$self/base.apk"
    private val nested = "/data/user/0/$host/files/$self"

    private fun sample(
        packages: Array<String>? = arrayOf(self), files: String? = parent, data: String? = files,
        code: String? = base, source: String? = code, group: String? = "0::/uid_81", isolated: Boolean = false,
    ): Map<String, String> {
        val inputs = ContainerInputs(self, 81, Reading.read { packages }, Reading.read { group }, Reading.read { files })
        val before = inputs.baseline()
        val result = ContainerDiagnostics.compare(inputs, Reading.read { isolated }, Reading.read { data },
            Reading.read { code }, Reading.read { source })
        assertEquals(before, inputs.baseline())
        assertFalse(result.toString().contains(host) || result.toString().contains(self) || '/' in result.toString())
        return result
    }

    @Test fun uidIsNotRequiredToObserveOtherSources() {
        assertEquals("SUSPICIOUS", sample(files = nested)["av.state"])
        val hidden = sample(null, files = nested)
        assertEquals("SUSPICIOUS", hidden["av.state"])
        assertEquals("LIMITED", hidden["av.required"])
        assertEquals("NONE", hidden["av.link"])
        val shared = sample(arrayOf(host, self), files = nested)
        assertEquals("SELF", shared["av.uid"])
        assertEquals("NONE", shared["av.link"])
        val confirmed = sample(arrayOf(host), files = nested)
        assertEquals("LINKED", confirmed["av.link"])
        assertEquals("true", confirmed["av.legacyUid"])
        assertEquals("false", confirmed["av.legacyPath"])
        assertEquals("SUSPICIOUS", confirmed["av.state"])
        assertEquals("CONFLICT", sample(arrayOf(host), nested, code = "/data/data/example.other/base.apk")["av.link"])
        assertEquals("NONE", sample(arrayOf(host), nested, isolated = true)["av.link"])
    }

    @Test fun pathsRequireComparableViews() {
        assertEquals("NORMAL", sample(files = "/data/data/$self", data = parent)["av.state"])
        assertEquals("NORMAL", sample(files = "/data/user_de/10/$self")["av.state"])
        assertEquals("CONFLICT", sample(files = nested, data = parent)["av.data"])
        assertEquals("UNAVAILABLE", sample(files = "/mnt/other/$self")["av.state"])
        assertEquals("MALFORMED", sample(files = "/data/user/0/$host/../$self")["av.data"])
        assertEquals("TRUNCATED", sample(files = "/" + "a".repeat(4096))["av.data"])
        assertEquals("OTHER", sample(files = "/data/data/$self.extra")["av.data"])
        assertEquals("NOT_APPLICABLE", sample(code = "/data/data/$host/split_feature.apk")["av.apk"])
        assertEquals("CONFLICT", sample(source = "/data/data/$host/base.apk")["av.apk"])
        assertEquals("LINKED", sample(arrayOf(host), files = null, code = "/data/data/$host/base.apk")["av.link"])
    }

    @Test fun controlGroupConflictsCannotReplaceBaseline() {
        val rows = listOf("0::/uid_81", "1:cpu:/uid_82/pid_11")
        val forward = sample(group = rows.joinToString("\n"))
        val reverse = sample(group = rows.reversed().joinToString("\n"))
        assertEquals("CONFLICT", forward["av.group"])
        assertEquals("false", forward["av.legacyUid"])
        assertEquals("true", reverse["av.legacyUid"])
        assertEquals(forward - "av.legacyUid", reverse - "av.legacyUid")
        assertEquals("MALFORMED", sample(group = "0::/uid_81x")["av.group"])
        assertEquals("TRUNCATED", sample(group = "x".repeat(16385))["av.group"])
        assertEquals("NORMAL", sample(group = null, code = null)["av.state"])
        assertEquals("UNAVAILABLE", sample(emptyArray())["av.state"])
        assertEquals("UNAVAILABLE", sample(isolated = true)["av.state"])
        assertEquals("DETECTED", ContainerDiagnostics.state(true, true, false).name)
    }

    @Test fun concurrentObservationsHaveNoHistory() {
        val pool = Executors.newFixedThreadPool(4)
        try {
            val calls = List(40) { index ->
                pool.submit<Boolean> {
                    if (index % 2 == 0) sample(files = nested)["av.state"] == "SUSPICIOUS"
                    else sample()["av.state"] == "NORMAL"
                }
            }
            assertTrue(calls.all { it.get() })
        } finally {
            pool.shutdown()
        }
    }
}
