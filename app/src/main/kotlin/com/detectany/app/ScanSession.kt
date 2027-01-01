package com.detectany.app

import android.app.Activity
import android.os.Handler
import android.os.Looper
import com.detectany.online.OnlineSdk
import com.detectany.online.ScanConsent
import java.util.concurrent.atomic.AtomicBoolean

internal sealed interface ScanState {
    data object Idle : ScanState
    data object Waiting : ScanState
    data object Cancelled : ScanState
    data object Unavailable : ScanState
    data object UpgradeRequired : ScanState
    data class Complete(val receipt: OnlineSdk.Receipt) : ScanState
}

/** A session belongs to one consent action. All UI and ownership changes run on the main thread. */
internal class ScanSession(private val owner: Activity, private val review: ScanConsent,
                           private val finish: (ScanState) -> Unit) : AutoCloseable {
    private val main = Handler(Looper.getMainLooper())
    private val active = AtomicBoolean(true)
    private var worker: Thread? = null

    fun start() {
        if (worker != null || !active.get()) return
        worker = Thread({
            val outcome = try {
                val receipt = OnlineSdk.submitCandidate(owner,review)
                if (receipt.reason == OnlineSdk.Reason.UNSUPPORTED) ScanState.UpgradeRequired
                else ScanState.Complete(receipt)
            } catch (_: IllegalStateException) { ScanState.Unavailable }
              catch (_: IllegalArgumentException) { ScanState.Unavailable }
              catch (_: SecurityException) { ScanState.Unavailable }
              catch (_: UnsatisfiedLinkError) { ScanState.Unavailable }
            main.post { complete(outcome) }
        },"candidate-scan").also { it.start() }
    }

    private fun complete(result: ScanState) {
        if (!active.get()) return
        close()
        finish(result)
    }

    override fun close() {
        if (!active.getAndSet(false)) return
        review.close()
        worker?.interrupt()
        worker = null
    }
}
