package com.detectany.app

import com.detectany.engine.PlatformAdmission
import com.detectany.engine.PlatformStrategy
import com.detectany.protocol.Contract.Rejection
import com.detectany.protocol.platformtrial.*
import com.detectany.selfguard.SelfGuardService
import org.junit.Assert.*
import org.junit.Test
import com.detectany.collectors.virtualenv.EmulatorMatching
import com.detectany.fixtures.publicVirtualTable
import com.detectany.sdk.VirtualTargets
import com.detectany.sdk.internal.VirtualReader
import com.detectany.sdk.internal.PostureReader
import com.detectany.sdk.internal.GuardReader
import com.detectany.sdk.LocalServiceTargets
import com.detectany.core.nativeplatform.views.DeviceViews
import com.detectany.core.nativeplatform.views.NetworkView
import com.detectany.core.nativeplatform.views.ServiceViews

class PilotPlatformFixtureTest {
    @Test fun virtualTargetsKeepTheLegacyBitOrderAndRejectPathChanges() {
        val t = publicVirtualTable()
        assertEquals(EmulatorMatching.BUILD_PATTERNS, t.builds)
        val fields = listOf("generic", "sdk_gphone", "other", "RANCHU")
        val legacy = EmulatorMatching.buildPatternHits(fields[0], fields[1], fields[2], fields[3])
        val mask = VirtualReader.mask(t.builds) { name -> fields.any { it.contains(name, true) } }
        assertEquals(legacy, t.builds.filterIndexed { index, _ -> mask and (1 shl index) != 0 })
        assertEquals(63, VirtualReader.mask(t.renderers) { true })
        assertEquals(127, VirtualReader.mask(t.hardware) { true })
        assertThrows(IllegalArgumentException::class.java) {
            VirtualTargets(t.builds, t.hardware.reversed(), t.renderers)
        }
    }

    @Test fun restrictedPosturePreservesUnknownAndServiceRelations() {
        fun capture(name: String): ByteArray {
            val services = PostureReader.services(LocalServiceTargets(1, setOf(name)),
                { "$name/.Enabled" }, { mapOf("$name/$name.Enabled" to ServiceViews.Profile(33, 0, 0, true, false)) })
            val bytes = PostureReader.encode(NetworkView(null, null, emptySet(), incomplete = true),
                services, false, false, false, DeviceViews.Sim(true, listOf(10, 1), "AA", "BB", true),
                DeviceViews.Battery(true, 100, 0, 0, 1, false), DeviceViews.Region("AA", "BB", "zone", "CC")).data
            val admitted = PlatformAdmission.posture(bytes)
            assertEquals(PlatformStrategy.Status.DEGRADED, PlatformStrategy.posture(admitted).status)
            assertEquals(listOf(63), admitted.services)
            assertEquals(101, admitted.levelPlusOne)
            assertEquals(1, admitted.loaded)
            assertEquals(1, admitted.absent)
            return bytes
        }
        assertArrayEquals(capture("one.local"), capture("two.private"))
    }

    @Test fun guardDoesNotSerializePidOrBaselineAndCatchesDrift() {
        fun inspect(seed: Int) = SelfGuardService(
            { byteArrayOf(seed.toByte()) }, { seed.toLong() }, { seed.toLong() },
            byteArrayOf(0), 0L, ByteArray::contentEquals,
        ).inspectWithStatus()
        val trial = PlatformTrial()
        val inspection = inspect(1)
        trial.compareGuard(inspection, inspection.findings)
        assertArrayEquals(trial.encode(inspection), trial.encode(inspect(99)))
        assertThrows(IllegalStateException::class.java) {
            trial.compareGuard(inspection, inspection.findings.reversed())
        }
    }

    @Test fun independentGuardMatchesLegacyBytesAndJavaRelations() {
        val trial = PlatformTrial()
        val reference = ByteArray(36).also { it[35] = 42 }
        for (signature in listOf(ByteArray(32), ByteArray(32) { 1 })) {
            for (dex in listOf(42L, 43L)) {
                for (trace in listOf(-1L, 0L, 11L)) {
                    val old = SelfGuardService({ signature }, { dex }, { trace },
                        ByteArray(32), 42L, ByteArray::contentEquals).inspectWithStatus()
                    val result = GuardReader({ reference }, { signature }, { dex }, { trace },
                        ByteArray::contentEquals).read()
                    assertArrayEquals(trial.encode(old), result.data)
                    trial.compareGuard(old, old.findings)
                }
            }
        }
        val absent = GuardReader({ null }, { error("signer") }, { error("dex") }, { 0 },
            ByteArray::contentEquals).read()
        val limited = PlatformStrategy.guard(PlatformAdmission.guard(absent.data))
        assertEquals(PlatformStrategy.Status.DEGRADED, limited.status)
        assertTrue(limited.matches.isEmpty())
    }

    // Synthetic states only. This fixture cannot call an attestation service.
    private fun replay(
        chain: Chain, source: Revocation, age: Freshness, scope: Scope,
        claim: Boolean = false, differences: Int = 0,
    ): PlatformStrategy.ProofResult {
        val bytes = SyntheticProofSample.newBuilder().setVersion(1).setChain(chain)
            .setRevocation(source).setFreshness(age).setScope(scope).setHardwareClaim(claim)
            .setCrossDifferences(differences).build().toByteArray()
        return PlatformStrategy.syntheticProof(PlatformAdmission.syntheticProof(bytes))
    }

    @Test fun failedOrAbsentProofIsNotAnExplicitContradiction() {
        for (chain in listOf(
            Chain.CHAIN_TIMEOUT, Chain.CHAIN_OLD_DEVICE, Chain.CHAIN_UNAVAILABLE,
            Chain.CHAIN_ERROR, Chain.CHAIN_EMPTY, Chain.CHAIN_UNSUPPORTED,
        )) {
            val result = replay(chain, Revocation.REVOCATION_NOT_CHECKED,
                Freshness.FRESHNESS_UNKNOWN, Scope.SCOPE_NONE)
            assertEquals(PlatformStrategy.Status.DEGRADED, result.status)
            assertEquals(chain.name.removePrefix("CHAIN_"), result.reason.name)
            assertTrue(result.matches.isEmpty())
        }
        assertTrue(replay(Chain.CHAIN_REJECTED, Revocation.REVOCATION_LIVE,
            Freshness.FRESHNESS_CURRENT, Scope.SCOPE_CHAIN).matches.isEmpty())
        for ((chain, rule) in listOf(
            Chain.CHAIN_SOFTWARE to "attest.software_backed",
            Chain.CHAIN_REVOKED to "attest.keybox_revoked",
        )) {
            val result = replay(chain, Revocation.REVOCATION_LIVE, Freshness.FRESHNESS_CURRENT, Scope.SCOPE_CHAIN)
            assertEquals(rule, result.matches.single().id)
            assertEquals(chain == Chain.CHAIN_REVOKED, result.matches.single().grade == "A")
        }
    }

    @Test fun syntheticScopeAndFreshnessAreIndependent() {
        val current = replay(Chain.CHAIN_HARDWARE, Revocation.REVOCATION_SNAPSHOT,
            Freshness.FRESHNESS_CURRENT, Scope.SCOPE_CROSS_CHECK)
        assertTrue(current.matches.isEmpty())
        assertEquals(PlatformStrategy.Status.OK, current.status)
        val partial = replay(Chain.CHAIN_HARDWARE, Revocation.REVOCATION_UNAVAILABLE,
            Freshness.FRESHNESS_EXPIRED, Scope.SCOPE_CROSS_CHECK, differences = 2)
        assertEquals(PlatformStrategy.Status.DEGRADED, partial.status)
        assertEquals("attest.cross.bootloader_lock_mismatch", partial.matches.single().id)
        assertThrows(Rejection::class.java) {
            replay(Chain.CHAIN_REJECTED, Revocation.REVOCATION_LIVE, Freshness.FRESHNESS_CURRENT,
                Scope.SCOPE_CHAIN, differences = 1)
        }
    }
}
