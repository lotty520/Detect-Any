package com.detectany.app

import com.detectany.online.OnlineSdk
import com.detectany.online.ScanConsent
import org.junit.Assert.*
import org.junit.Test

class TicketTest {
    @Test fun oneReviewPerTierCannotStartWithoutApproval() {
        for (tier in OnlineSdk.Tier.values()) {
            ScanConsent.candidate(tier).use { review ->
                assertEquals(5002, review.plan)
                assertEquals(tier, review.tier)
                assertFalse(review.active("integrity",tier))
                assertTrue(review.approve())
                assertFalse(review.approve())
                assertFalse(review.active("integrity",tier))
            }
        }
    }

    @Test fun dismissalInvalidatesApproval() {
        for (tier in OnlineSdk.Tier.values()) {
            val review = ScanConsent.candidate(tier)
            review.close()
            assertFalse(review.approve())
            assertFalse(review.active("integrity",tier))
        }
    }
}
