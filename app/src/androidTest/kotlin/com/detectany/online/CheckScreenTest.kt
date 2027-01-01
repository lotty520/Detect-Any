package com.detectany.online

import android.os.Build
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Condition
import com.detectany.app.MainActivity
import com.detectany.app.R
import com.detectany.app.ScanState
import com.detectany.app.ui.CheckScreen
import com.detectany.app.ui.theme.SharkTheme
import com.detectany.online.OnlineSdk.*
import org.junit.Assert.*
import org.junit.Test

/** Render synthetic states without approving a review or opening a network session. */
class CheckScreenTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)
    private val context = instrumentation.targetContext

    private fun show(scenario: ActivityScenario<MainActivity>, state: ScanState, compact: Boolean = false) {
        scenario.onActivity { activity ->
            activity.setContent {
                SharkTheme(darkTheme = compact) {
                    val density = LocalDensity.current
                    CompositionLocalProvider(LocalDensity provides Density(density.density, if (compact) 1.5f else 1f)) {
                        Box(Modifier.width(if (compact) 320.dp else 412.dp)) {
                            val tier = (state as? ScanState.Complete)?.receipt?.result?.tier ?: Tier.L1
                            CheckScreen(tier, state, onSelect = { error("Unexpected change") }, onAction = {})
                        }
                    }
                }
            }
        }
    }

    @Test fun conclusiveRiskAndProofAreBothVisible() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val coverage = Coverage(emptyMap())
            val risk = Risk(85, true, Rating.HIGH, listOf(RiskCategory.ROOT_KERNEL))
            val result = Result("fixture", Tier.L3, Decision.DECIDED, PolicyCoverage.LIMITED, coverage,
                risk, Proof.UNAVAILABLE, 6)
            show(scenario, ScanState.Complete(Receipt(Delivery.ACCEPTED, Reason.OK, result, coverage, LongArray(6), 0)))
            expect(context.getString(R.string.score, 85))
            expect(context.getString(R.string.selected_level, "L3", context.getString(R.string.level_deep)))
            expect(context.getString(R.string.high))
            expect(context.getString(R.string.risk_root_kernel))
            expect(context.getString(R.string.conclusive))
            expect(context.getString(R.string.proof_unavailable))
            expect(context.getString(R.string.limited))
            assertFalse(device.hasObject(By.textContains(RiskCategory.ROOT_KERNEL.name)))
            assertFalse(device.hasObject(By.textContains(Proof.UNAVAILABLE.name)))
            assertFalse(device.hasObject(By.text(context.getString(R.string.limits))))
            assertFalse(device.hasObject(By.text(context.getString(R.string.deep))))
        }
    }

    @Test fun longCategoryListExpandsAndCollapsesInReportOrder() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val coverage = Coverage(emptyMap())
            val risk = Risk(55, false, Rating.MEDIUM,
                listOf(RiskCategory.AUTOMATION, RiskCategory.EMULATOR, RiskCategory.HOOK))
            val result = Result("fixture", Tier.L2, Decision.DECIDED, PolicyCoverage.LIMITED, coverage,
                risk, null, 6)
            show(scenario, ScanState.Complete(Receipt(Delivery.ACCEPTED, Reason.OK, result, coverage, LongArray(6), 0)))
            val names = listOf(R.string.risk_automation, R.string.risk_emulator, R.string.risk_hook)
                .map { context.getString(it) }
            val more = context.getString(R.string.more_categories, names.size)
            expect(context.getString(R.string.categories))
            expect(names[0])
            expect(names[1])
            assertFalse(device.hasObject(By.text(names[2])))
            expect(more)
            device.findObject(By.text(more)).click()
            expect(names[2])
            val bounds = names.map { device.findObject(By.text(it)).visibleBounds }
            bounds.zipWithNext().forEach { (a, b) ->
                assertTrue("Labels must be separated in reading order", a.bottom < b.top ||
                    (a.top == b.top && a.right < b.left))
            }
            device.findObject(By.text(context.getString(R.string.less_categories))).click()
            expect(more)
            expect(names[1])
            assertFalse(device.hasObject(By.text(names[2])))
        }
    }

    @Test fun confirmedLabelsWrapBelowHeadingOnNarrowScreens() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val coverage = Coverage(emptyMap())
            val risk = Risk(85, true, Rating.HIGH, listOf(RiskCategory.ANTI_DETECT_PRESENT,
                RiskCategory.OVERLAY_INJECTION, RiskCategory.ROOT_USERSPACE))
            val result = Result("fixture", Tier.L3, Decision.DECIDED, PolicyCoverage.LIMITED, coverage,
                risk, Proof.UNAVAILABLE, 6)
            val state = ScanState.Complete(Receipt(Delivery.ACCEPTED, Reason.OK, result, coverage, LongArray(6), 0))
            show(scenario, state, compact = true)
            val heading = context.getString(R.string.conclusive)
            val first = context.getString(R.string.risk_anti_detect_present)
            val second = context.getString(R.string.risk_overlay_injection)
            val third = context.getString(R.string.risk_root_userspace)
            val more = context.getString(R.string.more_categories, 3)
            expect(heading)
            expect(first)
            expect(second)
            expect(more)
            fun bounds(text: String) = device.findObject(By.text(text)).visibleBounds
            assertTrue(bounds(heading).bottom < bounds(first).top)
            assertTrue(bounds(more).bottom < bounds(first).top)
            assertTrue(bounds(first).bottom < bounds(second).top)
            assertFalse(device.hasObject(By.text(third)))
            device.findObject(By.text(more)).click()
            expect(third)
            assertTrue(bounds(second).bottom < bounds(third).top)
            val proof = context.getString(R.string.proof)
            expect(proof)
            assertTrue(bounds(third).bottom < bounds(proof).top)
            assertEquals("Proof heading must fit on one line", bounds(heading).height().toFloat(),
                bounds(proof).height().toFloat(), 2f)
            device.findObject(By.text(context.getString(R.string.less_categories))).click()
            expect(more)
            assertFalse(device.hasObject(By.text(third)))
        }
    }

    @Test fun confirmationWithoutCategoriesDoesNotOfferExpansion() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val coverage = Coverage(emptyMap())
            val risk = Risk(80, true, Rating.HIGH, emptyList())
            val result = Result("fixture", Tier.L2, Decision.DECIDED, PolicyCoverage.LIMITED, coverage, risk, null, 6)
            show(scenario, ScanState.Complete(Receipt(Delivery.ACCEPTED, Reason.OK, result, coverage, LongArray(6), 0)))
            expect(context.getString(R.string.conclusive))
            expect(context.getString(R.string.limited))
            assertFalse(device.hasObject(By.text(context.getString(R.string.more_categories, 0))))
            assertFalse(device.hasObject(By.text(context.getString(R.string.less_categories))))
        }
    }

    private fun expect(text: String) {
        // The same Compose node can change text without changing its bounds.
        val visible = device.wait(Condition<UiDevice, Boolean> {
            if (Build.VERSION.SDK_INT >= 34) instrumentation.uiAutomation.clearCache()
            it.hasObject(By.text(text))
        }, 5000)
        assertTrue("Missing $text", visible)
    }

    @Test fun zeroAndNoDecisionRemainDistinct() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val coverage = Coverage(emptyMap())
            fun result(risk: Risk?): ScanState {
                val decision = if (risk == null) Decision.NO_DECISION else Decision.DECIDED
                val result = Result("fixture", Tier.L1, decision, PolicyCoverage.LIMITED, coverage, risk, null, 6)
                return ScanState.Complete(Receipt(Delivery.ACCEPTED, Reason.OK, result, coverage, LongArray(6), 0))
            }
            val zero = context.getString(R.string.score, 0)
            show(scenario, result(Risk(0, false, Rating.LOW, emptyList())))
            expect(zero)
            expect(context.getString(R.string.low))
            expect(context.getString(R.string.limits))
            show(scenario, result(null))
            expect(context.getString(R.string.undecided))
            assertFalse(device.hasObject(By.text(zero)))
            assertFalse(device.hasObject(By.text(context.getString(R.string.limits))))
            for ((delivery, message) in listOf(Delivery.UNKNOWN to R.string.unknown,
                Delivery.REJECTED to R.string.rejected, Delivery.NOT_SENT to R.string.not_sent)) {
                show(scenario, ScanState.Complete(Receipt(delivery, Reason.TRANSPORT, null, null, LongArray(6), 0)))
                expect(context.getString(message))
                assertFalse(device.hasObject(By.text(zero)))
                assertFalse(device.hasObject(By.textContains(Reason.TRANSPORT.name)))
            }
        }
    }

    @Test fun narrowDarkScreenKeepsActionsReachableAtLargeFontScale() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for ((state, message) in listOf(ScanState.Waiting to R.string.scanning,
                ScanState.Cancelled to R.string.cancelled, ScanState.Unavailable to R.string.connection,
                ScanState.UpgradeRequired to R.string.update)) {
                show(scenario, state, compact = true)
                expect(context.getString(message))
                expect(context.getString(if (state == ScanState.Waiting) R.string.cancel else R.string.review_again))
            }
        }
    }
}
