package com.detectany.collectors.virtualenv

import android.app.Activity
import android.app.Application
import android.content.Context
import android.os.Bundle
import android.os.Looper
import com.detectany.core.model.ScanTier
import com.detectany.identity.*
import java.lang.ref.WeakReference
import java.util.concurrent.*

internal fun <T : Any> Read<WeakReference<T>>.resolve() = convert {
    val live = it.get()
    if (live == null) Read.missing(ReadState.CHANGED) else Read.of(live)
}

// Only weak references to live objects. No View references are carried into the scan.
internal class Page(activity: Activity) {
    val owner = WeakReference(activity)
    val name = observe { activity.javaClass.name }.convert { Read.of(WeakReference(it)) }
    val packageName = observe { activity.componentName?.packageName }.convert { Read.of(WeakReference(it)) }
    val component = observe { activity.componentName?.className }.convert { Read.of(WeakReference(it)) }
    val defined = observe { activity.javaClass.classLoader }.convert { Read.of(WeakReference(it)) }
    val context = observe { activity.classLoader }.convert { Read.of(WeakReference(it)) }
}

internal class Pages(val app: Application) : Application.ActivityLifecycleCallbacks {
    private val active = mutableListOf<Page>()
    private var overflow = false
    private var closed = false
    private var generation = 0L
    var holders = 0

    @Synchronized fun snapshot(): Pair<Long, Read<Page>> {
        val page = when {
            closed -> Read.missing(ReadState.CHANGED)
            overflow -> Read.missing(ReadState.TRUNCATED)
            active.size > 1 -> Read.missing(ReadState.AMBIGUOUS)
            active.isEmpty() -> Read.missing(ReadState.NO_PAGE)
            active.first().owner.get() == null -> Read.missing(ReadState.CHANGED)
            else -> Read.of(active.first())
        }
        return generation to page
    }

    @Synchronized fun clear() {
        closed = true
        generation++
        active.clear()
    }

    override fun onActivityResumed(activity: Activity) {
        if (synchronized(this) { closed || overflow }) return
        val page = Page(activity)
        synchronized(this) {
            if (closed || overflow) return
            generation++
            active.removeAll { it.owner.get() === activity || it.owner.get() == null }
            if (active.size == 8) {
                overflow = true
                active.clear()
            } else active.add(page)
        }
    }

    @Synchronized override fun onActivityPaused(activity: Activity) {
        if (active.removeAll { it.owner.get() === activity || it.owner.get() == null }) generation++
    }

    override fun onActivityDestroyed(activity: Activity) = onActivityPaused(activity)
    override fun onActivityCreated(activity: Activity, state: Bundle?) = Unit
    override fun onActivityStarted(activity: Activity) = Unit
    override fun onActivityStopped(activity: Activity) = Unit
    override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
}

internal fun runIdentity(
    expired: () -> Boolean,
    collect: () -> RuntimeFacts,
    evaluate: (RuntimeFacts) -> Interpretation,
): Map<String, String> {
    if (expired()) return failure(Reason.TIMEOUT)
    val facts = observe(collect).value ?: return failure(Reason.CAPTURE_FAILED)
    if (expired()) return failure(Reason.TIMEOUT)
    val output = observe { evaluate(facts).project(facts.tier) }.value ?: return failure(Reason.ENGINE_FAILED)
    return if (expired()) failure(Reason.TIMEOUT) else output
}

internal enum class CaptureStage { START, LOADERS, MANIFEST, MODULE, OWNER, TASK, UID, INTERPRET, PROJECT }
internal class Progress {
    @Volatile var stage = CaptureStage.START
}

private fun failure(reason: Reason) = mapOf("ri.failure" to reason.name)

/** Install and close on the main thread. Last close invalidates every pending scan. */
object RuntimeIdentityMonitor {
    @Volatile private var session: Pages? = null
    private var codeSources: AutoCloseable? = null
    // No queue or unbounded thread creation if an OEM package service stalls.
    private val worker by lazy {
        ThreadPoolExecutor(0, 1, 30, TimeUnit.SECONDS, SynchronousQueue(), ThreadFactory { task ->
            Thread(task, "C10-identity").apply { isDaemon = true }
        })
    }

    fun install(app: Application): AutoCloseable {
        check(Looper.myLooper() == Looper.getMainLooper())
        val pages = session ?: Pages(app).also { app.registerActivityLifecycleCallbacks(it); session = it }
        check(pages.app === app)
        if (pages.holders == 0) {
            codeSources = com.detectany.collectors.memmap.CodeSourceSession.attach()
            // Prepare only synthetic values, off the main thread. No context reads or cached facts.
            observe { worker.execute { observe { prepareInterpreter() } } }
        }
        pages.holders++
        var open = true
        return AutoCloseable {
            check(Looper.myLooper() == Looper.getMainLooper())
            if (open) {
                open = false
                if (--pages.holders == 0) {
                    codeSources?.close()
                    codeSources = null
                    session = null
                    pages.clear()
                    app.unregisterActivityLifecycleCallbacks(pages)
                }
            }
        }
    }

    private fun prepareInterpreter() {
        val budget = FactBudget()
        val graph = readGraph(budget, { Read.of(Unit) }, { "fixture.Loader" }, { null }, { it })
        val module = ModuleReader.collect(Read.of("/demo/base.apk!/lib/arm64-v8a/libdetectany_native.so"),
            "/demo/base.apk", null, null, budget)
        val manifest = declarations(Read.of("demo"), budget, 1, 1) { Declaration("Page", "demo") }
        val uid = Read.of(1)
        val refs = uidRefs(uid, uid, uid, uid, uid, uid, ReadState.VALUE)
        processLabel("demo\u0000".byteInputStream(), budget)
        matchedTask(1, listOf(1), budget, { it }) { TaskOwners(Read.of("demo"), Read.of("demo")) }
        val input = RuntimeFacts(28, 2, graph, Read.of("demo"), Read.of("Page"), Read.of("Page"), manifest, module,
            minor = 1, ownership = OwnershipFacts(Read.of("demo"), Read.of("demo"), Read.of("demo"),
                Read.of("demo"), Read.of("demo"), Read.of("demo"), Read.of("demo"), Read.of("Page"), refs, Read.of("Page")))
        interpret(input, Rules(3)).project(2)
    }

    internal fun scan(context: Context, tier: ScanTier): Map<String, String> {
        val pages = session ?: return emptyMap()
        if (tier == ScanTier.L1 || Looper.myLooper() == Looper.getMainLooper() ||
            context !== pages.app && context.applicationContext !== pages.app) return emptyMap()
        val progress = Progress()
        val deadline = System.nanoTime() + 10_000_000
        val (start, page) = pages.snapshot()
        val expired = { session !== pages || System.nanoTime() - deadline >= 0 }
        val output = try {
            val result = worker.submit(Callable {
                var verified = start
                val summary = runIdentity(expired, {
                    val facts = capture(pages.app, page, if (tier == ScanTier.L2) 2 else 3, FactBudget(expired), progress)
                    verified = pages.snapshot().first
                    if (start == verified) facts else facts.discardPage()
                }, {
                    progress.stage = CaptureStage.INTERPRET
                    interpret(it, Rules(3)).also { progress.stage = CaptureStage.PROJECT }
                })
                verified to summary
            })
            val (verified, summary) = result.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS)
            when {
                expired() -> failure(Reason.TIMEOUT)
                pages.snapshot().first != verified -> failure(Reason.CAPTURE_FAILED)
                else -> summary
            }
        } catch (_: TimeoutException) {
            failure(Reason.TIMEOUT)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            emptyMap()
        } catch (_: RejectedExecutionException) {
            failure(Reason.TIMEOUT)
        } catch (_: ExecutionException) {
            failure(Reason.CAPTURE_FAILED)
        }
        if (session !== pages) return emptyMap()
        return if (output["ri.failure"] == "TIMEOUT") output + ("ri.stage" to progress.stage.name) else output
    }
}
