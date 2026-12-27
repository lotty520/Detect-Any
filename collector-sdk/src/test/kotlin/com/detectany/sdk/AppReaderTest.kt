package com.detectany.sdk

import com.detectany.core.nativeplatform.views.AppViews
import com.detectany.protocol.Wire
import com.detectany.protocol.apptrial.AppRelation
import com.detectany.protocol.apptrial.AppState
import com.detectany.sdk.LocalAppTargets.Target
import com.detectany.sdk.internal.AppReader
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class AppReaderTest {
    @Test fun firstVisibleAndPinPrecedenceSurviveInputMutation() {
        val names = mutableListOf("test.first", "test.second", "test.third")
        val rows = mutableListOf(Target(names, listOf("ab".repeat(32)), listOf("unused")))
        val table = LocalAppTargets(7, rows)
        names.clear()
        rows.clear()
        val seen = mutableListOf<String>()
        val sample = AppReader(table, { name, signing ->
            assertTrue(signing)
            seen.add(name)
            if (name == "test.first") null else AppViews.Visible("AB".repeat(32), "/private")
        }, { _, _, _ -> error("content must be skipped") }).read()
        assertEquals(listOf("test.first", "test.second"), seen)
        assertEquals(listOf(AppRelation.PIN_EQUAL), Wire.appTrial(sample.data).relationsList)
    }

    @Test fun hiddenAndWrongSignerNeverConfirmContent() {
        val table = LocalAppTargets(7, listOf(Target(listOf("test.hidden")),
            Target(listOf("test.wrong"), listOf("ab".repeat(32)))))
        val snapshot = AppReader(table, { name, _ ->
            if (name == "test.hidden") null else AppViews.Visible("cd".repeat(32), null)
        }, { _,_,_ -> error("unexpected content") }).read()
        assertEquals(listOf(AppRelation.NOT_OBSERVED, AppRelation.PIN_DIFFERENT),
            Wire.appTrial(snapshot.data).relationsList)
    }

    @Test fun absentListAndOverflow() {
        val empty = AppReader(LocalAppTargets(1, emptyList()), { _, _ -> error("query") })
        assertEquals(AppState.UNCONFIGURED, Wire.appTrial(empty.read().data).state)
        val rows = List(64) { Target(listOf("test.candidate")) }
        val reader = AppReader(LocalAppTargets(2, rows), { _, _ -> null })
        assertEquals(64, Wire.appTrial(reader.read().data).relationsCount)
        assertThrows(IllegalArgumentException::class.java) { LocalAppTargets(2, rows + rows.first()) }
        assertThrows(IllegalArgumentException::class.java) { Target(listOf("/invalid")) }
        assertThrows(IllegalArgumentException::class.java) { Target(listOf("test.app"), listOf("00")) }
    }

    @Test fun unreadableContentAndQueryDenialRemainDistinct() {
        val table = LocalAppTargets(1, listOf(Target(listOf("test.one"), markers = listOf("x"))))
        val result = AppReader(table, { _, _ -> AppViews.Visible(null, "/private") },
            { _, _, _ -> throw SecurityException() }).read()
        assertEquals(AppRelation.CONTENT_UNCONFIRMED, Wire.appTrial(result.data).getRelations(0))
        assertThrows(SecurityException::class.java) {
            AppReader(table, { _, _ -> throw SecurityException() }).read()
        }
    }

    @Test fun contentBudgetIsSharedAcrossFilesAndMarkersCanCrossBlocks() {
        val apk = File.createTempFile("fixture", ".apk")
        try {
            apk.writeText("a".repeat(65535) + "bc")
            val budget = AppViews.Budget(apk.length())
            assertEquals(setOf("abc"), AppViews.scan(apk.path, listOf("abc"), budget))
            assertThrows(IllegalStateException::class.java) { AppViews.scan(apk.path, listOf("abc"), budget) }
        } finally {
            apk.delete()
        }
    }
}
