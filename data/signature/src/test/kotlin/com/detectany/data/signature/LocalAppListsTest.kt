package com.detectany.data.signature

import com.detectany.core.model.Confidence
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class LocalAppListsTest {
    private val fixture = """
        {
          "schemaVersion": 1,
          "apps": [{"id":"app.demo","packageNames":["org.example.one"],"dexStrings":["marker"],
                    "framework":"demo","confidence":"C","category":"AUTOMATION"}],
          "appPaths": [{"id":"path.demo","path":"/data/data/org.example.one","confidence":"C","category":"AUTOMATION"}],
          "automationPackages":["org.example.service"],
          "accessibilityAllowlist":["org.example.trusted"],
          "remoteDesktop":{"org.example.one":"one","org.example.two":"two"}
        }
    """.trimIndent()

    @Test fun remoteDesktopAndServicesDoNotExpandPackageVisibility() {
        val local = LocalAppLists.parse(fixture)
        assertEquals(setOf("org.example.one"), local.queries)
        assertEquals("two", local.remoteDesktop["org.example.two"])
        val entries = local.collectorEntries(BundledSignatureDb.db)
        assertEquals(Confidence.C, entries.apps.single().confidence)
        assertEquals(listOf("marker"), entries.apps.single().dexStrings)
        assertEquals(1, entries.paths.count { it.id == "path.demo" })
    }

    @Test fun publicUpdatesCannotReactivateLocalQueries() {
        val local = LocalAppLists.parse(fixture)
        val snapshot = BundledSignatureDb.db.copy(apps = local.apps, paths = BundledSignatureDb.db.paths + local.appPaths)
        val empty = LocalAppLists.EMPTY.collectorEntries(snapshot)
        assertTrue(empty.apps.isEmpty())
        assertEquals(BundledSignatureDb.toEntries().paths, empty.paths)
        assertEquals(1, local.collectorEntries(snapshot).paths.count { it.id == "path.demo" })
    }

    @Test fun malformedOrAmbiguousInputFailsBeforePackaging() {
        for (bad in listOf(
            "{", """{"schemaVersion":2}""", """{"schemaVersion":1,"unknown":[]}""",
            fixture.replace("org.example.one", "bad&name"),
            fixture.replace("org.example.two", "bad&name"),
            fixture.replace("/data/data/", "/system/"),
            fixture.replace("AUTOMATION", "INVALID"),
            fixture.replace("org.example.service", ""),
            fixture.replace("marker", ""),
            fixture.replace("path.demo", "path.su.demo"),
        )) assertFailsWith<IllegalArgumentException> { LocalAppLists.parse(bad) }
    }
}
