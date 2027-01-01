package com.detectany.example

import com.detectany.online.OnlineSdk
import org.junit.Assert.*
import org.junit.Test

class ArtifactTest {
    @Test fun optionalObservationUsesOnlySdkAtCompileTime() {
        assertNotNull(JavaHost::reviewExisting)
        assertNotNull(::reviewExisting)
        assertEquals(1, JavaHost.existingDirect(1).matchedPort)
        assertEquals(65535, existingUpgraded(65535).matchedPort)
        assertNull(JavaHost.existingDirect(null).matchedPort)
        assertNull(existingUpgraded(null).matchedPort)
    }

    @Test fun publicEntryFromBothLanguages() {
        val javaEntry = JavaHost::submit
        val kotlinEntry = ::submit
        assertNotNull(javaEntry)
        assertNotNull(kotlinEntry)
        assertEquals("NO_DECISION", OnlineSdk.Decision.NO_DECISION.name)
        assertEquals("LOW", OnlineSdk.Rating.LOW.name)
        assertEquals("HOOK", OnlineSdk.RiskCategory.HOOK.name)
        assertTrue(OnlineSdk::class.java.constructors.isEmpty())
        assertFalse(OnlineSdk::class.java.methods.any { it.name == "collectAndSubmit" })
        for (name in listOf("online.QuickTable", "online.FullRead", "online.AndroidQuick",
                "sdk.AndroidFullReaders", "sdk.QuickCollectorSdk","sdk.FullCollectorSdk","engine.QuickStrategy",
                "engine.CollectionResultV1","engine.DetectionEngine","transport.SharkTransport")) {
            assertThrows(ClassNotFoundException::class.java) { Class.forName("com.detectany.$name") }
        }
    }
}
