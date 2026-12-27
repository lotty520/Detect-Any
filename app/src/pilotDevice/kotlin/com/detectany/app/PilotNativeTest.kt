package com.detectany.app

import com.detectany.core.nativeplatform.ObservedProperty
import com.detectany.core.nativeplatform.ObservedSmaps
import com.detectany.core.nativeplatform.views.MapsParser
import org.junit.Assert.*
import org.junit.Test
import com.detectany.protocol.FactProjection
import com.detectany.protocol.v1.*
import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry

class PilotNativeTest {
    @Test fun streamingSmapsMatchesLocalParserAndRejectsInvalidBudgets() {
        val starts = longArrayOf(0x1000, 0x4000)
        val header = "1000-2000 r-xp 00 00:00 0 /fixture"
        val rows = listOf(header, "Private_Dirty:  9 kB", "3000-4000 r-xp", "Private_Dirty: 7 kB",
            "4000-5000 r-xp", "Private_Dirty:\t4 kB", header, "Private_Dirty: 0 kB")
        val expected = MapsParser.parseSmapsPrivateDirty(rows)
        for (pad in listOf(0, 8136, 8184, 8192)) {
            val data = ("x".repeat(pad) + "\n" + rows.joinToString("\n")).toByteArray()
            assertEquals(starts.count { (expected[it] ?: 0L) > 0 }, ObservedSmaps.count(starts, data))
        }
        val data = rows.joinToString("\n").toByteArray()
        for (bad in listOf(longArrayOf(-1), longArrayOf(2, 1), longArrayOf(1, 1), LongArray(1025))) {
            assertEquals(-1, ObservedSmaps.count(bad, data))
        }
        for (bad in listOf("", "x".repeat(8193), "Private_Dirty: 1 kB",
            "$header\nPrivate_Dirty: invalid", "$header\nPrivate_Dirty: 1\u0000")) {
            assertEquals(-1, ObservedSmaps.count(starts, bad.toByteArray()))
        }
    }

    @Test fun boundedEncoding() {
        val cells = intArrayOf(1,1,1,1,1,1,2,1,1,8)
        val row = PathRow.newBuilder().setTargetId(1).setObservationId(1).setDirect(Reading.PRESENT)
            .setLibc(Reading.PRESENT).setJava(Reading.PRESENT).setKind(FileKind.REGULAR).setExecutable(true)
            .setNativeDelta(Delta.MATCH).setJavaDelta(Delta.MATCH).setExistenceConfirmation(Reading.NOT_READ).build()
        for (n in listOf(1,4,64)) {
            val input = IntArray(n * 10) { cells[it % 10] }
            val rows = List(n) { row }
            val expected = FactProjection.paths(rows).toByteArray()
            val bytes = ObservedProperty.encodePaths(input, expected.size)
            assertArrayEquals(expected, bytes)
            assertNull(ObservedProperty.encodePaths(input, expected.size-1))
            input.fill(0)
            assertArrayEquals(expected, bytes)
        }
        for (size in listOf(-1, 0, 4097, Int.MAX_VALUE)) assertNull(ObservedProperty.encodePaths(cells, size))
        for (length in listOf(0,9,11,641,650)) assertNull(ObservedProperty.encodePaths(IntArray(length),4096))
        val random = java.util.Random(1)
        repeat(2000) {
            val invalid = cells.clone()
            invalid[random.nextInt(10)] = if (it % 2 == 0) Int.MAX_VALUE else -1-random.nextInt(1024)
            assertNull(ObservedProperty.encodePaths(invalid,4096))
        }
        val batch = List(4) { row }
        val input = IntArray(40) { cells[it % 10] }
        fun timings(run: () -> Any?): Long {
            repeat(100) { checkNotNull(run()) }
            val ns = LongArray(300) {
                val start = System.nanoTime()
                checkNotNull(run())
                System.nanoTime() - start
            }
            ns.sort()
            return ns[284]
        }
        val generated = timings { FactProjection.paths(batch).toByteArray() }
        val native = timings { ObservedProperty.encodePaths(input, 4096) }
        InstrumentationRegistry.getInstrumentation().sendStatus(0, Bundle().apply {
            putString("codecAggregate", "is64=${android.os.Process.is64Bit()} generatedNs=$generated nativeNs=$native")
        })
    }
    @Test fun sourceAndDestinationLimits() {
        for (n in listOf(0, 90, 91, 92, 254, 255, 256)) {
            val flags = if (n == 256) 5 else if (n > 91) 4 else 0
            assertArrayEquals(intArrayOf(n, minOf(91, n), flags), ObservedProperty.fixture(n))
        }
        assertNull(ObservedProperty.fixture(-1))
        assertNull(ObservedProperty.fixture(257))
    }
}
