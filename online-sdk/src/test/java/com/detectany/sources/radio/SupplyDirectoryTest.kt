package com.detectany.sources.radio

import com.detectany.sources.Access
import java.io.IOException
import java.io.InterruptedIOException
import java.nio.file.AccessDeniedException
import java.nio.file.DirectoryIteratorException
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SupplyDirectoryTest {
    @get:Rule val temp = TemporaryFolder()

    @Test fun readsOnlyEmptinessAndPreservesUnknownOnLegacy() {
        val dir = temp.newFolder()
        for (api in listOf(24,25,26,35)) assertEquals(true,supplyEmpty(dir,api))
        val file = dir.resolve("supply").also { it.createNewFile() }
        for (api in listOf(24,25,26,35)) assertEquals(false,supplyEmpty(dir,api))
        assertEquals(Access.UNKNOWN,observe({}) { supplyEmpty(file,24) }.state)
        assertEquals(Access.UNAVAILABLE,observe({}) { supplyEmpty(file,26) }.state)
    }

    @Test fun deniedAndFailedReadsNeverImplyAnEmptyDirectory() {
        for (failure in listOf(AccessDeniedException("fixture"), IOException())) {
            for (error in listOf(failure,DirectoryIteratorException(failure))) {
                var calls = 0
                val value = observe({}) { SupplyDirectory26.checked { calls++; throw error } }
                assertEquals(1,calls)
                assertNull(value.value)
                assertEquals(if (failure is AccessDeniedException) Access.RESTRICTED else Access.UNAVAILABLE,value.state)
            }
        }
        assertThrows(InterruptedIOException::class.java) {
            observe({}) { SupplyDirectory26.checked { throw DirectoryIteratorException(InterruptedIOException()) } }
        }
    }
}
