package com.detectany.sdk.internal

import com.detectany.collector.BoundedRunner
import com.detectany.core.nativeplatform.*
import com.detectany.protocol.AndroidQuickV1
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString
import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class QuickReadTest {
    private val scan = ByteString.copyFrom(ByteArray(16) { it.toByte() })
    private val plan = AndroidQuickV1.VERSION
    private val files = List(4) { "path$it" }
    private val keys = List(17) { "key$it" }
    private val bridge = "fixture"

    private class FakePaths(private val denied: Boolean, private val fail: Boolean = false) :
        SyscallBackend, TriplePathExecutor.JavaStatView {
        val svc = mutableListOf<String>()
        val libc = mutableListOf<String>()
        val java = mutableListOf<String>()
        override fun statSvc(path: String) = StatOutcome.Errno(if (denied) 13 else 2).also {
            svc.add(path)
            if (fail) throw IOException()
        }
        override fun statLibc(path: String) = StatOutcome.Errno(if (denied) 13 else 2).also { libc.add(path) }
        override fun stat(path: String) = StatOutcome.Errno(2).also { java.add(path) }
    }

    @Test fun preservesBytesAndReadOrderForDefaultReversedAndRemappedPlans() {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val custom = AndroidQuickV1.ITEMS.map { it.toBuilder().setItemId(100 + it.itemId).build() }
        BoundedRunner().use { runner ->
            for (registry in listOf(AndroidQuickV1.ITEMS, AndroidQuickV1.ITEMS.reversed(), custom)) {
                for (scenario in 0..4) {
                    val denied = scenario == 3
                    val backend = FakePaths(denied)
                    val first = MutableList(17) { Sample.of("value") }
                    if (scenario == 1) first[5] = Sample.of(null)
                    if (scenario == 2) first[3] = Sample.of("")
                    if (scenario == 4) first.fill(Sample.of(null))
                    val second = Sample.of(if (scenario == 0) "green" else null)
                    val extra = (6..17).filter { first[it-1].value == null }.associateWith { Sample.of(null) }
                    val sequence = first + extra.values + second
                    val reads = mutableListOf<String>()
                    val client = QuickRead(scan, plan, registry, files, keys, bridge, runner)
                    assertEquals(2, client.tasks(backend, backend) { error("Unexpected read") }.size)
                    val actual = client.readUsing(System.nanoTime(), 3_000_000_000, backend, backend) { key ->
                        reads.add(key)
                        sequence[reads.lastIndex]
                    }
                    assertEquals(files, backend.svc)
                    assertEquals(files, backend.libc)
                    assertEquals(if (denied) emptyList() else files, backend.java)
                    assertEquals(keys + extra.keys.map { keys[it - 1] } + keys.first(), reads)
                    assertEquals(registry.map { it.itemId }, actual.map { it.itemId })

                    // Reference the original block round trip with the same fixed inputs.
                    val projection = QuickProjection(scan, plan, registry)
                    val fake = FakePaths(denied)
                    val observer = PathObserver(files, fake, fake)
                    files.forEach { observer.executor.probe(it) }
                    observer.finish()
                    val byId = (listOf(projection.paths(observer.rows)) +
                        projection.properties(first, extra, second, bridge)).associateBy { it.itemId }
                    val expected = registry.map { ObservationBlock.parseFrom(byId.getValue(it.itemId).toByteArray()) }
                    val bytes = projection.envelope(actual).toByteArray()
                    digest.update(bytes)
                    assertArrayEquals(projection.envelope(expected).toByteArray(), bytes)
                    if (registry === custom) {
                        val rows = actual.filter { it.schemaId == 2 && it.hasPayload() }
                            .flatMap { PropertyBatch.parseFrom(it.payload).rowsList }
                        assertTrue(rows.flatMap { it.relationRefsList }.all { ref ->
                            custom.any { it.itemId == ref.itemId }
                        })
                    } else {
                        assertEquals(actual.count { it.hasPayload() }, CollectionDecoder.onlineQuick(bytes).samples.size)
                    }
                }
            }
        }
        // M4 reference over the 15 synthetic envelopes in the order above.
        assertEquals("d5fec711b756348ce06690ea33d970c27ed8866da2b0264cb0e1183eac8782f7",
            digest.digest().joinToString("") { "%02x".format(it) })
    }

    @Test fun failuresKeepIndependentReasonsAndRejectForeignReferences() {
        val items = AndroidQuickV1.ITEMS
        val backend = FakePaths(false, fail = true)
        val reads = mutableListOf<String>()
        BoundedRunner().use { runner ->
            val client = QuickRead(scan, plan, items, files, keys, bridge, runner)
            val blocks = client.readUsing(System.nanoTime(), 3_000_000_000, backend, backend) { key ->
                reads.add(key)
                if (key == keys[5] || reads.size > keys.size) throw IOException()
                Sample.of("value")
            }
            assertEquals(files, backend.svc)
            assertEquals(keys + keys[5] + keys.first(), reads)
            assertEquals(listOf(0, 15, 5, 0), blocks.map { it.coverage.resolved })
            assertEquals(listOf(Reason.READ_FAILURE, Reason.RESTRICTED, Reason.RESTRICTED, Reason.RESTRICTED),
                blocks.map { it.reason })
            assertEquals(listOf(ExecutionStatus.FAILED) + List(3) { ExecutionStatus.PARTIAL }, blocks.map { it.status })
            val envelope = QuickProjection(scan, plan, items).envelope(blocks)
            assertEquals(3, CollectionDecoder.onlineQuick(envelope.toByteArray()).samples.size)
            val foreign = envelope.toBuilder().setScanId(ByteString.copyFrom(ByteArray(16) { 7 })).build()
            assertThrows(com.detectany.protocol.Contract.Rejection::class.java) {
                CollectionDecoder.onlineQuick(foreign.toByteArray())
            }
        }
    }

    @Test fun invalidPlansAndExpiredRoundsDoNotRead() {
        val backend = FakePaths(false)
        var reads = 0
        val items = AndroidQuickV1.ITEMS
        BoundedRunner().use { runner ->
            fun run(registry: List<PlanItem>, budget: Long = 1_000_000_000L) =
                QuickRead(scan, plan, registry, files, keys, bridge, runner)
                    .readUsing(System.nanoTime(), budget, backend, backend) { reads++; Sample.of(null) }
            assertThrows(IllegalArgumentException::class.java) { run(items.dropLast(1)) }
            assertThrows(IllegalArgumentException::class.java) { run(items.dropLast(1) + items.first()) }
            assertThrows(IllegalArgumentException::class.java) {
                run(items.dropLast(1) + items.last().toBuilder().setItemId(items.first().itemId).build())
            }
            assertThrows(IllegalArgumentException::class.java) {
                run(items.dropLast(1) + items.last().toBuilder().setTargetSetId(100).build())
            }
            assertThrows(IllegalArgumentException::class.java) { run(items, 0) }
            assertEquals(0, reads)
            assertTrue(backend.svc.isEmpty())
        }
    }
}
