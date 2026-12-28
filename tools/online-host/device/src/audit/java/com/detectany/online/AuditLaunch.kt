package com.detectany.online

import a.d as CandidateSubmission
import a.e as CandidateTransport
import android.app.Activity
import android.content.Context
import android.os.Bundle
import androidx.test.platform.app.InstrumentationRegistry
import com.detectany.protocol.AndroidOnlineV2
import com.detectany.protocol.CollectionDecoder
import com.detectany.protocol.Wire
import org.junit.Test
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket

/** The same ephemeral test APK provides both entry points. Neither starts a round without a permit. */
class AuditRunnerTest {
    @Test fun controlled() {
        val runner = InstrumentationRegistry.getInstrumentation()
        check(runner is androidx.test.runner.AndroidJUnitRunner)
        launch(runner.targetContext, InstrumentationRegistry.getArguments(), 1)
    }
}

class AuditActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (state != null) return finish()
        val args = intent.extras ?: return finish()
        Thread({
            try {
                val active = try {
                    InstrumentationRegistry.getInstrumentation()
                } catch (_: IllegalStateException) { null }
                check(active == null)
                launch(applicationContext, args, 2)
            } finally {
                runOnUiThread { finish() }
            }
        }, "AuditControl").start()
    }
}

private fun launch(app: Context, args: Bundle, group: Int) {
    val nonce = requireNotNull(args.getString("nonce"))
    check(nonce.matches(Regex("[a-f0-9]{32}")))
    val endpoint = requireNotNull(args.getString("port")).toInt()
    val control = requireNotNull(args.getString("control")).toInt()
    check(endpoint in 1024..65535 && control in 1024..65535 && control != endpoint)
    Socket().use { socket ->
        socket.connect(InetSocketAddress("127.0.0.1", control), 4000)
        socket.soTimeout = 20000
        val output = socket.getOutputStream()
        val input = DataInputStream(socket.getInputStream())
        output.write(nonce.toByteArray(Charsets.US_ASCII))
        output.write(group)
        System.loadLibrary("local_smaps")
        val transport = CandidateTransport("127.0.0.1", endpoint)
        publicFullReader(app).use { reader ->
            repeat(3) { i ->
                output.write(10 + i)
                val bytes = ByteArray(64)
                input.readFully(bytes)
                val key = String(bytes, Charsets.US_ASCII)
                check(key.matches(Regex("[a-f0-9]{64}")))
                output.write(round(reader, transport, key))
            }
        }
        output.write(20)
    }
}

private fun round(reader: FullRead, transport: CandidateTransport, key: String): Int {
    val start = System.nanoTime()
    val frame = try {
        reader.collect(start, 2_500_000_000L)
    } catch (failure: InterruptedException) {
        if (System.nanoTime() - start < 2_500_000_000L) throw failure
        return 1
    }
    val decoded = CollectionDecoder.onlineFull(frame)
    val envelope = decoded.envelope
    check(envelope.plan == AndroidOnlineV2.VERSION)
    check(envelope.blocksList.map { it.itemId } == listOf(1,2,3,4,6,7,8,9,10,11,12,100))
    for (block in envelope.blocksList.filter { it.hasPayload() }) {
        val body = Wire.boundSample(block.payload.toByteArray())
        check(body.scanId == envelope.scanId && body.domainsCount == 0)
        check(block.itemId == 2 || body.groupsCount + body.sharedCount == 0)
    }
    val tier = OnlineSdk.Tier.L2
    val coverage = OnlineSdk.Coverage(decoded, tier)
    check(coverage.planned == 12 && coverage.unconfigured == 0)
    val call = CandidateSubmission(transport, key, envelope.toByteArray())
    val sending = System.nanoTime()
    if (sending - start >= 2_500_000_000L) return 1
    call.a(5_000_000_000L)
    if (call.d != 200 || call.e == null)
        return if (System.nanoTime() - sending >= 5_000_000_000L) 1 else 2
    val result = d.a(call.e, envelope.scanId.toByteArray(), tier, coverage)
    if (System.nanoTime() - start >= 7_500_000_000L) return 1
    check(result.outputVersion == 2 && result.tier == tier && result.coverage === coverage)
    check((result.decision == OnlineSdk.Decision.DECIDED) == (result.risk != null))
    return 0
}
