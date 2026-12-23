package com.detectany.collectors.virtualenv

import com.detectany.core.model.CollectorId
import com.detectany.core.model.CollectorResult
import com.detectany.core.model.UserEnvironment
import com.detectany.core.model.UserEnvironment.Basis
import com.detectany.core.model.UserEnvironment.Type
import kotlin.test.*

class UserEnvironmentProbeTest {
    private val probe = UserEnvironmentProbe
    private val clone = "android.os.usertype.profile.CLONE"

    @Test fun workProfileIsIndependentOfProfileFlag() {
        assertEquals(Type.WORK, probe.sample(managed = true).type)
        assertEquals(Type.WORK, probe.sample(managed = true, profile = true, legacyHint = true).type)
        assertEquals(Type.UNKNOWN, probe.sample(system = false, managed = false).type)
        assertEquals(Type.FULL_USER, probe.sample(system = false, profile = false).type)
        assertEquals(Type.SYSTEM, probe.sample(system = true).type)
    }

    @Test fun nonManagedPrivateAndOemHintsAreNotClones() {
        val ambiguous = probe.sample(managed = false, profile = true)
        assertEquals(Type.OTHER_PROFILE, ambiguous.type)
        for (sample in listOf(
            ambiguous, probe.sample(legacyHint = true),
            probe.sample(typeName = "android.os.usertype.profile.PRIVATE", profile = true),
            probe.sample(typeName = "unknown.oem", profile = true, legacyHint = true),
            probe.sample(installs = 0),
        )) assertTrue(probe.findings(sample).isEmpty())
    }

    @Test fun declaredTypesAndConflicts() {
        for ((name, type) in mapOf(
            "full.SECONDARY" to Type.SECONDARY, "full.GUEST" to Type.GUEST,
            "full.SYSTEM" to Type.SYSTEM, "profile.PRIVATE" to Type.PRIVATE,
            "profile.CLONE" to Type.CLONE, "profile.MANAGED" to Type.WORK,
        )) {
            val user = probe.sample(typeName = "android.os.usertype.$name")
            assertEquals(type, user.type)
            assertEquals(Basis.USER_TYPE, user.basis)
        }
        for (user in listOf(
            probe.sample(typeName = clone, system = true), probe.sample(typeName = clone, managed = true),
            probe.sample(typeName = clone, profile = false), probe.sample(profile = false, managed = true),
            probe.sample(system = true, profile = true),
        )) {
            assertEquals(Type.UNKNOWN, user.type)
            assertEquals(Basis.CONFLICT, user.basis)
            assertTrue(probe.findings(user).isEmpty())
        }
    }

    @Test fun targetsExcludeSelfAndDuplicatesAndCoexistWithClone() {
        assertEquals(0, probe.installations(10, listOf(10)) { error("self") }.total)
        val targets = probe.installations(10, listOf(11, 10, 11, 12)) { probe.classify(managed = it == 11) }
        val count = targets.total
        assertEquals(1, targets.work)
        assertEquals(2, count)
        val user = probe.sample(typeName = clone, profile = true, managed = false, visible = 3, installs = count)
        val hits = probe.findings(user)
        assertEquals(listOf("virtual.clone_user"), hits.map { it.ruleId })
        assertTrue(probe.findings(probe.sample(managed = true, installs = 1)).isEmpty())
        assertFalse(hits.toString().contains("999"))
        assertFalse(hits.toString().contains("userId"))
        val result = CollectorResult(CollectorId.C10_VIRTUAL_ENV, CollectorResult.Status.OK, meta = user.toMeta())
        assertEquals(user, UserEnvironment.from(result))
        assertNull(UserEnvironment.from(result.copy(status = CollectorResult.Status.BLOCKED)))
        assertNull(UserEnvironment.from(result.copy(meta = emptyMap())))
    }

    @Test fun failedReadIsNotZeroAndOtherFieldsSurvive() {
        val denied = probe.installations(0, listOf(10)) { throw SecurityException() }
        assertEquals(1, denied.total)
        assertNull(denied.work)
        assertNull(probe.installations(0, listOf(10)) { probe.classify() }.work)
        val sample = probe.sample(system = true, visible = 1, installs = probe.observe<Int> { throw SecurityException() })
        assertEquals(Type.SYSTEM, sample.type)
        assertEquals(1, sample.visibleUsers)
        assertNull(sample.otherInstalls)
        assertTrue(probe.findings(sample).isEmpty())
    }

    @Test fun threeSpacesAgreeOnTheSameDistributionWithoutPromotingOtherClones() {
        val types = mapOf(0 to "android.os.usertype.full.SYSTEM", 10 to "android.os.usertype.profile.MANAGED", 999 to clone)
        for ((self, name) in types) {
            val read = mutableListOf<Int>()
            val targets = probe.installations(self, listOf(0, 999, 10, 999, self)) {
                read += it
                probe.classify(system = it == 0, profile = it != 0, managed = it == 10, typeName = types[it])
            }
            assertEquals(2, read.size)
            assertEquals(types.keys - self, read.toSet())
            val user = probe.sample(typeName = name, visible = 4, installs = targets.total,
                workInstalls = targets.work, otherTypes = targets.counts)
            assertEquals(3, user.visibleInstalls)
            assertEquals(mapOf(Type.SYSTEM to 1, Type.WORK to 1, Type.CLONE to 1), user.installsByType)
            assertEquals(if (self == 999) 1 else 0, probe.findings(user).size)
            val meta = user.toMeta()
            assertFalse(meta.toString().contains("999"))
            assertEquals(user, UserEnvironment.from(CollectorResult(CollectorId.C10_VIRTUAL_ENV, CollectorResult.Status.OK, meta = meta)))
        }
    }

    @Test fun unavailableAndConflictingPeersCannotBeCountedAsClones() {
        val targets = probe.installations(0, listOf(10, 11, 12, 13, 14, 15)) {
            when (it) {
                10 -> probe.classify(managed = true)
                11 -> probe.classify(typeName = clone, managed = true)
                12 -> probe.classify(profile = true, managed = false)
                13 -> throw SecurityException()
                14 -> probe.classify(typeName = "android.os.usertype.profile.PRIVATE")
                else -> probe.classify(typeName = "oem.unknown")
            }
        }
        assertEquals(6, targets.total)
        assertNull(targets.work)
        assertEquals(mapOf(Type.WORK to 1, Type.UNKNOWN to 3, Type.OTHER_PROFILE to 1, Type.PRIVATE to 1), targets.counts)
        assertEquals(Type.SYSTEM, probe.classify(system = true).type)
        assertEquals(Type.UNKNOWN, probe.classify(system = true, typeName = clone).type)
    }

    @Test fun absentOrMalformedBreakdownDoesNotInventTypes() {
        val state = probe.sample(system = true, installs = 2, visible = 5)
        assertNull(state.installsByType)
        assertNull(state.copy(otherInstalls = null).visibleInstalls)
        assertEquals(mapOf(Type.SYSTEM to 1), state.copy(otherInstalls = 0).installsByType)
        assertNull(state.copy(otherTypes = mapOf(Type.WORK to 1)).installsByType)
        assertNull(state.copy(workInstalls = 0, otherTypes = mapOf(Type.WORK to 2)).installsByType)
        assertEquals(mapOf(Type.SYSTEM to 1, Type.WORK to 2), state.copy(otherTypes = mapOf(Type.WORK to 2)).installsByType)
    }
}
