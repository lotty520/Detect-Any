package com.detectany.collectors.virtualenv

import com.detectany.identity.*
import kotlin.test.*

class OwnershipReaderTest {
    @Test fun localRefsNeverContainRawUid() {
        val uid = Read.of(1073456)
        val refs = uidRefs(uid, uid, Read.of(1073457), Read.of(1073457), uid, uid, ReadState.DENIED)
        assertEquals(1, refs.os.value)
        assertEquals(2, refs.info.value)
        assertEquals(refs.info.value, refs.installed.value)
        assertEquals(refs.os.value, refs.worker.value)
        assertFalse(refs.toString().contains("1073456"))
        val name = Read.of("demo")
        val before = OwnershipFacts(name, name, name, name, name, name, name, name, refs, name)
        val after = before.withoutPage()
        assertEquals(ReadState.CHANGED, after.taskTop.state)
        assertEquals(ReadState.CHANGED, after.baseClass.state)
        assertEquals(ReadState.CHANGED, after.topClass.state)
        assertEquals(ReadState.CHANGED, after.componentPackage.state)
        assertEquals("demo", after.processLabel.value)
    }

    @Test fun firstFieldOnly() {
        val source = "demo:child\u0000Secret".byteInputStream()
        assertEquals("demo:child", processLabel(source, FactBudget()).value)
        assertEquals('S'.code, source.read())
        for (s in listOf("", "/private/name\u0000", "x\n\u0000", "notTerminated", "x".repeat(256) + "\u0000")) {
            assertNull(processLabel(s.byteInputStream(), FactBudget()).value)
        }
    }

    @Test fun onlyReadOwnersOfUniqueCurrentTask() {
        fun select(ids: List<Int>, late: Boolean = false) = matchedTask(42, ids, FactBudget { late }, { it }) {
            assertEquals(42, it)
            TaskOwners(Read.of("top"), Read.of("base"))
        }
        assertEquals(ReadState.ABSENT, select(listOf(10, 11)).state)
        assertEquals(ReadState.AMBIGUOUS, select(listOf(42, 42)).state)
        assertEquals(ReadState.TIMEOUT, select(listOf(42), true).state)
        assertEquals(ReadState.TRUNCATED, select(List(9) { 42 }).state)
        assertEquals("top", select(listOf(10, 42)).value?.top?.value)
    }
}
