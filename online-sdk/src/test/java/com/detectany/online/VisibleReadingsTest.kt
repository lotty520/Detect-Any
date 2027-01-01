package com.detectany.online

import android.content.pm.ApplicationInfo
import com.detectany.online.OnlineSdk.Tier
import com.detectany.online.VisibleReadings.Owner
import com.detectany.online.VisibleReadings.Service
import com.detectany.protocol.Contract
import com.detectany.protocol.ObservationV4
import com.detectany.protocol.ObservationV4.*
import com.detectany.protocol.VisibleInventory
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class VisibleReadingsTest {
    @Test fun inventoryUsesSharedUpload() {
        for (tier in listOf(Tier.L2,Tier.L3)) {
            val review = ScanConsent.candidateWithInventory(tier)
            val receipt = UploadSessionTest.run("gzip", review)
            assertEquals(OnlineSdk.Delivery.REJECTED, receipt.delivery)
            assertFalse(review.inventoryActive())
        }
    }

    private fun owner(name:String,flags:Int=0) = Owner(name,flags)
    private fun names(r:Reading) = r.rows.map { it.value().decodeToString() }
    private fun source(
        installed: () -> List<Owner> = { emptyList() },
        configured: () -> String? = { "" },
        enabled: () -> List<Service>? = { emptyList() },
        lookup: (String) -> Owner? = { null },
        active: () -> Boolean = { true },
        nanos: () -> Long = { 0L }
    ) = VisibleReadings(installed,configured,enabled,lookup,active,nanos)

    @Test fun explicitOneShotReviewAndQuickIsolation() {
        assertThrows(IllegalArgumentException::class.java) { ScanConsent.candidateWithInventory(Tier.L1) }
        for (tier in listOf(Tier.L2,Tier.L3)) {
            val old = ScanConsent.candidate(tier)
            assertTrue(old.approve() && old.beginCandidate(tier) {})
            assertFalse(old.inventoryActive())
            old.close()
            val review = ScanConsent.candidateWithInventory(tier)
            var reads=0
            val inventory = source(installed={ reads++;emptyList() },active=review::inventoryActive)
            val reader = PlatformReadings(tier,visible=inventory)
            assertThrows(IOException::class.java) { reader.read(Field.APPLICATION) }
            assertTrue(review.approve())
            assertFalse(review.approve())
            assertFalse(review.beginCandidate(Tier.L1) {})
            assertThrows(IOException::class.java) { reader.read(Field.SERVICE) }
            assertTrue(review.beginCandidate(tier) {})
            val quick = PlatformReadings(Tier.L1,visible=inventory)
            for (field in listOf(Field.APPLICATION,Field.SERVICE))
                assertThrows(IOException::class.java) { quick.read(field) }
            assertEquals(0,reads)
            assertEquals(State.COMPLETE,reader.read(Field.APPLICATION).state)
            assertEquals(1,reads)
            review.close()
            assertFalse(review.inventoryActive())
            assertThrows(IOException::class.java) { reader.read(Field.APPLICATION) }
            assertEquals(1,reads)
        }
    }

    @Test fun filtersSystemUpdatesMissingAndConflictingOwners() {
        val system = owner("org.system",ApplicationInfo.FLAG_SYSTEM)
        val update = owner("org.update",ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)
        val a=source(installed={listOf(system,update,owner("org.system"),owner("org.visible"),
            owner("org.second"),owner("org.visible"),owner("bad name"))},
            configured={"org.update/.A:org.unknown/.A:org.visible/.A:org.other/.B:org.mismatch/.A:bad"},
            enabled={listOf(Service("org.system/.A",system),Service("org.update/.A",update),
                Service("org.visible/org.visible.A",owner("org.visible")),
                Service("org.mismatch/.A",owner("org.other")))},
            lookup={if (it=="org.other") owner(it) else null})
        val apps=a.applications {}
        val services=a.services {}
        assertEquals(listOf("3,1,2","org.second","org.visible"),names(apps))
        assertEquals(listOf("3,2,18","S:org.other/org.other.B","B:org.visible/org.visible.A"),names(services))
        for (level in 2..3) {
            val fields=Field.values().filter { it.firstTier<=level }.associateWith {
                when(it) {
                    Field.APPLICATION -> apps
                    Field.SERVICE -> services
                    else -> Reading(State.RESTRICTED,emptyList())
                }
            }
            val packet=ObservationV4.encode(level,ByteArray(16),fields)
            val decoded=ObservationV4.decode(level,ByteArray(16),packet)
            assertEquals(names(services),names(decoded.getValue(Field.SERVICE)))
            for (hidden in listOf("org.update","org.system","org.mismatch","org.unknown"))
                assertFalse(packet.decodeToString().contains(hidden))
        }
    }

    @Test fun independentDeniedEmptyAndUnconfiguredSources() {
        val a=source(installed={throw SecurityException()},configured={null},
            enabled={listOf(Service("org.safe/.Svc",owner("org.safe")))})
        assertEquals(State.RESTRICTED,a.applications {}.state)
        assertEquals(listOf("3,0,4","M:org.safe/org.safe.Svc"),names(a.services {}))
        val b=source(configured={throw SecurityException()},enabled={null})
        assertEquals(State.RESTRICTED,b.services {}.state)
        assertEquals(listOf("3,0,0"),names(b.applications {}))
        assertEquals(State.UNAVAILABLE,source(configured={null},enabled={null}).services {}.state)
        assertEquals(State.COMPLETE,source().services {}.state)
        assertEquals(State.UNCONFIGURED,PlatformReadings(Tier.L2).read(Field.APPLICATION).state)
    }

    @Test fun cancellationTruncationAndInvalidFrames() {
        var allowed=true
        val a=source(configured={allowed=false;""},enabled={error("revoked")},active={allowed})
        assertThrows(IOException::class.java) { a.services {} }
        val truncated=source(installed={(1..600).map { owner("org.test.a$it") }}).applications {}
        assertEquals(State.PARTIAL,truncated.state)
        assertEquals(513,truncated.rows.size)
        VisibleInventory.check(Field.APPLICATION,truncated.state,truncated.rows)
        val bytes=source(installed={(1..400).map { owner("org.test.a$it"+"x".repeat(200)) }}).applications {}
        assertEquals(State.PARTIAL,bytes.state)
        assertTrue(bytes.rows.drop(1).sumOf { it.value().size } <= 65536)
        var clock=0L
        val late=source(installed={clock=500000000;listOf(owner("org.late"))},nanos={clock})
        assertEquals(listOf("3,0,1"),names(late.applications {}))
        assertEquals(State.COMPLETE,late.services {}.state)
        for (value in listOf("org.bad/.Service","org.visible","org.bad/invalid name","org.a/org.a.A")) {
            val rows=listOf(Row("services3","3,0,0".toByteArray()),Row("s0","S:$value".toByteArray()))
            assertThrows(Contract.Rejection::class.java) { VisibleInventory.check(Field.SERVICE,State.COMPLETE,rows) }
        }
    }
}
