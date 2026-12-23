package com.detectany.collectors.virtualenv

import android.app.Activity
import android.app.Application
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.identity.ReadState
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.Executors

class PagesTest {
    @Test fun multipleResumesOverflowAndOldCallbacks() {
        val runner = InstrumentationRegistry.getInstrumentation()
        val app = runner.targetContext.applicationContext as Application
        val state = Pages(app)
        val pool = Executors.newFixedThreadPool(2)
        try {
            runner.runOnMainSync {
                val pages = List(9) { Activity() }
                assertEquals(ReadState.NO_PAGE, state.snapshot().second.state)
                state.onActivityResumed(pages[0])
                val first = state.snapshot()
                assertEquals(ReadState.VALUE, first.second.state)
                state.onActivityResumed(pages[1])
                assertEquals(ReadState.AMBIGUOUS, state.snapshot().second.state)
                state.onActivityDestroyed(pages[0])
                assertNotEquals(first.first, state.snapshot().first)
                state.onActivityPaused(pages[1])
                assertEquals(ReadState.NO_PAGE, state.snapshot().second.state)
                pages.forEach(state::onActivityResumed)
                assertEquals(ReadState.TRUNCATED, state.snapshot().second.state)
                pages.forEach(state::onActivityPaused)
                assertEquals(ReadState.TRUNCATED, state.snapshot().second.state)
                state.clear()
                state.onActivityResumed(pages[0])
            }
            val reads = List(2) { pool.submit<ReadState> { state.snapshot().second.state } }
            reads.forEach { assertEquals(ReadState.CHANGED, it.get()) }
        } finally {
            pool.shutdownNow()
        }
    }
}
