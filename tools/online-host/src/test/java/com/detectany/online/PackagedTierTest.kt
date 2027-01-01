package com.detectany.online

import com.detectany.protocol.ObservationV4
import com.detectany.sources.*
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Test

class PackagedTierTest {
    @Test fun endpointIsNotReadWithoutConsentOrTicket() {
        for (tier in listOf(OnlineSdk.Tier.L2,OnlineSdk.Tier.L3)) for (approve in listOf(false,true)) {
            val review=ScanConsent.candidate(tier) { error("No valid ticket") }
            val ownerCalls=java.util.concurrent.atomic.AtomicInteger()
            val builder=OkHttpClient.Builder().addInterceptor { chain ->
                assertEquals(1,ownerCalls.incrementAndGet())
                assertEquals("/v6/tickets",chain.request().url.encodedPath)
                Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                    .message("fixture").code(426).body("".toResponseBody()).build()
            }
            if(approve) assertTrue(review.approve())
            val receipt=CandidateSession(review,tier,builder).submit { error("Reader opened") }
            assertEquals(if(approve) OnlineSdk.Reason.UNSUPPORTED else OnlineSdk.Reason.UNAUTHORIZED,receipt.reason)
            assertEquals(if(approve) 1 else 0,ownerCalls.get())
            assertNull(review.takeEndpoint())
            review.close()
        }
    }

    @Test fun packagedChallengeBindsTicketRoundAndObservations() {
        val values = ObservationV4.Field.values().filter { it.firstTier <= 3 && it != ObservationV4.Field.ATTESTATION }
            .associateWith { ObservationV4.Reading(ObservationV4.State.UNAVAILABLE, emptyList()) }.toMutableMap()
        fun property(value: String) = ObservationV4.Reading(ObservationV4.State.COMPLETE,
            listOf(ObservationV4.Row("fixture",value.toByteArray())))
        values[ObservationV4.Field.PROPERTY] = property("initial")
        val states = Input.entries.associateWith { Access.UNKNOWN }.toMutableMap()
        fun challenge(key: String, round: ByteArray) = SourceFrame.challenge(key, round, values, null, states)
        val round = ByteArray(16) { 1 }
        val key = "q".repeat(43)
        val first = challenge(key,round)
        assertEquals(32, first.size)
        assertFalse(first.contentEquals(ObservationV4.challenge(key,round,values)))
        states[Input.SIM] = Access.UNAVAILABLE
        assertFalse(first.contentEquals(challenge(key,round)))
        states[Input.SIM] = Access.UNKNOWN
        assertFalse(first.contentEquals(challenge("b".repeat(43),round)))
        assertFalse(first.contentEquals(challenge(key,ByteArray(16) { 2 })))
        assertArrayEquals(first,challenge(key,round))
        values[ObservationV4.Field.PROPERTY] = property("changed")
        assertFalse(first.contentEquals(challenge(key,round)))
    }

    @Test fun invalidTicketsNeverOpenAReader() {
        for (tier in OnlineSdk.Tier.values()) for (mode in listOf("upgrade","reject","bad","empty","duplicate","encoding","redirect","busy")) {
            val review = ScanConsent.candidate(tier)
            assertTrue(review.approve())
            var requests = 0
            val client = OkHttpClient.Builder().addInterceptor { chain ->
                val request = chain.request()
                assertEquals("https://shark.pvxhome.com/v6/tickets",request.url.toString())
                assertEquals(0L,request.body!!.contentLength())
                assertEquals("5002",request.header("X-Plan"))
                assertEquals("6",request.header("X-Summary-Version"))
                assertEquals(tier.name,request.header("X-Scan-Tier"))
                assertEquals(1,++requests)
                val body = when (mode) { "bad" -> "!".repeat(43); "empty" -> ""; else -> "q".repeat(43) }
                val status = when (mode) { "upgrade" -> 426; "reject" -> 401; "redirect" -> 307; "busy" -> 503; else -> 200 }
                Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(status).message("fixture")
                    .body(body.toResponseBody()).header("Content-Length",body.length.toString()).header("Content-Type","text/plain")
                    .apply {
                        if (mode == "duplicate") addHeader("Content-Length","43")
                        if (mode == "encoding") header("Content-Encoding","gzip")
                        if (mode == "redirect") header("Location","https://example.invalid/")
                    }.build()
            }
            val receipt = CandidateSession(review,tier,client).submit { error("Reader opened before a valid ticket") }
            assertNull(receipt.result)
            assertEquals(OnlineSdk.Delivery.NOT_SENT,receipt.delivery)
            assertEquals(when (mode) {
                "upgrade" -> OnlineSdk.Reason.UNSUPPORTED
                "reject" -> OnlineSdk.Reason.CREDENTIALS
                "busy", "redirect" -> OnlineSdk.Reason.TRANSPORT
                else -> OnlineSdk.Reason.INVALID_RESULT
            },receipt.reason)
            assertEquals(1,requests)
            assertFalse(review.approve())
        }
    }
}
