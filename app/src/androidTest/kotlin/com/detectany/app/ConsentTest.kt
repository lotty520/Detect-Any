package com.detectany.app

import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.detectany.online.OnlineSdk
import org.junit.Assert.*
import org.junit.Test

/** FR-002. No real ticket, device sample or upload. */
class ConsentTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext

    @Test fun allTiersRequireConsentBeforeCredentials() {
        for (tier in OnlineSdk.Tier.values()) {
            val review = com.detectany.online.ScanConsent.candidate(tier)
            assertEquals(5002, review.plan)
            assertTrue(review.candidateNotice(context).contains(tier.name))
            assertFalse(review.candidateNotice(context).contains("5002"))
            review.close()
            assertFalse(review.approve())
            assertFalse(review.active("integrity",tier))
        }
    }

    @Test fun reviewAndDismissEachTier() {
        val device = UiDevice.getInstance(instrumentation)
        fun find(text: String) = checkNotNull(device.wait(Until.findObject(By.text(text)), 5000)) { "Missing $text" }
        // MIUI denies background launches from the target app. Use the test shell as the launcher.
        val launch = device.executeShellCommand("am start -W -n ${context.packageName}/${MainActivity::class.java.name}")
        check("Status: ok" in launch) { "Unable to start the review screen" }
        find("Shark")
        assertFalse(device.hasObject(By.textContains("-dev")))
        find(context.getString(R.string.ready))
        find(context.getString(R.string.selected_level, "L1", context.getString(R.string.level_quick)))
        checkNotNull(device.findObject(By.desc(context.getString(R.string.about)))).click()
        find(context.getString(R.string.close)).click()
        for (tier in OnlineSdk.Tier.values()) {
            find(tier.name).click()
            val level = when (tier) {
                OnlineSdk.Tier.L1 -> R.string.level_quick
                OnlineSdk.Tier.L2 -> R.string.level_full
                OnlineSdk.Tier.L3 -> R.string.level_deep
            }
            val selected = context.getString(R.string.selected_level, tier.name, context.getString(level))
            find(selected)
            find(context.getString(R.string.start)).click()
            find(context.getString(R.string.allow, tier.name))
            val scope = when (tier) {
                OnlineSdk.Tier.L1 -> R.string.scope_quick
                OnlineSdk.Tier.L2 -> R.string.scope_full
                OnlineSdk.Tier.L3 -> R.string.scope_deep
            }
            find(context.getString(scope))
            find(context.getString(R.string.send_once, context.getString(R.string.notice)))
            com.detectany.online.ScanConsent.candidate(tier).use {
                assertFalse(device.hasObject(By.text(it.candidateNotice(context))))
                find(context.getString(R.string.more)).click()
                find(it.candidateNotice(context))
            }
            find(context.getString(R.string.less)).click()
            find(context.getString(scope))
            find(context.getString(R.string.approve))
            if (tier == OnlineSdk.Tier.L2) device.pressBack() else find(context.getString(R.string.cancel)).click()
            find(context.getString(R.string.ready))
            find(selected)
        }
        device.pressBack()
    }
}
