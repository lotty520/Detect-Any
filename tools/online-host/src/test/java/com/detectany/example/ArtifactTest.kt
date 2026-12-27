package com.detectany.example

import com.detectany.online.OnlineSdk
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class ArtifactTest {
    @Test fun publicEntryFromBothLanguages() {
        val results = LinkedBlockingQueue<OnlineSdk.Receipt>()
        val client = OnlineSdk("localhost",443,"integrity",{ _,_ -> false },
            { _,_ -> error("No credential access") },Runnable::run)
        client.use {
            val handle = JavaHost.submit(client,results::add)
            assertEquals(OnlineSdk.Reason.UNAUTHORIZED, results.poll(3,TimeUnit.SECONDS).reason)
            handle.cancel()
            submit(client) { results.add(it) }
            assertEquals(OnlineSdk.Delivery.NOT_SENT, results.poll(3,TimeUnit.SECONDS).delivery)
        }
        submit(client) { results.add(it) }
        assertEquals(OnlineSdk.Reason.CLOSED, results.poll(3,TimeUnit.SECONDS).reason)
        assertTrue(results.isEmpty())
        for (name in listOf("sdk.QuickCollectorSdk","sdk.FullCollectorSdk","engine.QuickStrategy",
                "engine.CollectionResultV1","engine.DetectionEngine","transport.SharkTransport")) {
            assertThrows(ClassNotFoundException::class.java) { Class.forName("com.detectany.$name") }
        }
    }
}
