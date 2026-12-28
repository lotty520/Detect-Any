package com.detectany.sdk.internal

import com.detectany.collector.BoundedRunner
import com.detectany.collector.Round
import com.detectany.sdk.internal.QuickProjection.Companion.PATH
import com.detectany.sdk.internal.QuickProjection.Companion.TARGET
import com.detectany.sdk.internal.QuickProjection.Companion.PAIR
import com.detectany.sdk.internal.QuickProjection.Companion.BOOT
import com.detectany.core.nativeplatform.*
import com.detectany.protocol.*
import com.detectany.protocol.v1.*
import com.google.protobuf.ByteString

internal class CollectionFailure(val state: BoundedRunner.State) : IllegalStateException(state.name)

/** A single set of device reads shared by the isolated pilot and online clients. */
internal class QuickRead(
    private val scanId: ByteString, private val plan: PlanRef, private val registry: List<PlanItem>,
    private val files: List<String>, private val properties: List<String>, private val condition: String,
    private val runner: BoundedRunner,
) {
    fun read(started: Long, budget: Long): List<ObservationBlock> {
        if (System.nanoTime() - started >= budget) throw CollectionFailure(BoundedRunner.State.TIMEOUT)
        NativePlatform.ensureLoaded()
        return readUsing(started, budget, JniSyscallBackend, TriplePathExecutor.FileJavaStatView(), { Sample.read(it) })
    }

    internal fun readUsing(started: Long, budget: Long, backend: SyscallBackend,
                           view: TriplePathExecutor.JavaStatView, property: (String) -> Sample): List<ObservationBlock> {
        val slots = tasks(backend, view, property)
        val results = runner.run(Round(plan, plan, slots, registry, System::nanoTime, started, budget))
        val propertyTask = registry.single { it.capabilityId == TARGET }.itemId
        return registry.map { item ->
            val outcome = results.getValue(if (item.capabilityId == PATH) item.itemId else propertyTask)
            if (outcome.state != BoundedRunner.State.READY) throw CollectionFailure(outcome.state)
            outcome.blocks().single { it.itemId == item.itemId }
        }
    }

    internal fun tasks(backend: SyscallBackend, view: TriplePathExecutor.JavaStatView,
                       property: (String) -> Sample): List<Round.Slot> {
        val items = registry.associateBy { it.capabilityId }
        require(plan == AndroidQuickV1.VERSION && registry.size == 4 && items.keys == setOf(PATH, TARGET, PAIR, BOOT))
        require(registry.all { it == AndroidQuickV1.item(it.itemId, it.capabilityId, true) })
        val projection = QuickProjection(scanId, plan, registry)
        val propertyItems = listOf(items.getValue(TARGET), items.getValue(PAIR), items.getValue(BOOT))
        return listOf(
            Round.Slot.blocks(listOf(items.getValue(PATH)), Round.Lane.IO, 4096, emptySet()) {
                val observer = PathObserver(files, backend, view)
                for (path in files) {
                    if (Thread.currentThread().isInterrupted) throw InterruptedException()
                    try {
                        observer.executor.probe(path)
                    } catch (_: Exception) {
                        // The observer records an interrupted probe as a failed target.
                    }
                }
                observer.finish()
                listOf(projection.paths(observer.rows))
            },
            Round.Slot.blocks(propertyItems, Round.Lane.IO, 4096, emptySet()) {
                fun read(key: String): Sample {
                    if (Thread.currentThread().isInterrupted) throw InterruptedException()
                    return try { property(key) } catch (_: Exception) {
                        Sample(null, Reading.READ_FAILED, Completeness.INAPPLICABLE)
                    }
                }
                val first = properties.map(::read)
                val extra = mutableMapOf<Int, Sample>()
                for (target in 6..17) {
                    if (first[target-1].value == null) extra[target] = read(properties[target-1])
                }
                projection.properties(first,extra,read(properties.first()),condition)
            },
        )
    }
}
