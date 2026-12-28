package com.detectany.online

import a.d as CandidateSubmission
import a.e as CandidateTransport
import android.app.Activity
import android.content.ContentProvider
import android.content.ContentValues
import android.net.Uri
import android.os.*
import com.detectany.plain.R
import com.detectany.protocol.*
import java.io.*
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.*

/** Shell can read one per-process challenge over Binder. Never put it in an intent or a file. */
class PairingProvider : ContentProvider() {
    companion object {
        internal val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        private val taken = AtomicBoolean()
    }
    override fun onCreate() = true
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        check(Binder.getCallingUid() == 2000 && mode == "r" && uri.path == "/proof")
        check(taken.compareAndSet(false, true))
        val pipe = ParcelFileDescriptor.createPipe()
        ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]).use { it.write(challenge) }
        return pipe[0]
    }
    override fun getType(uri: Uri) = null
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                       selectionArgs: Array<out String>?, sortOrder: String?) = null
    override fun insert(uri: Uri, values: ContentValues?) = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) = 0
}

class PlainActivity : Activity() {
    companion object {
        private val started = AtomicBoolean()
    }
    @Volatile private var connection: SSLSocket? = null
    @Volatile private var worker: Thread? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (state != null || !started.compareAndSet(false, true)) return finish()
        val port = intent.getIntExtra("control", -1)
        if (port !in 1024..65535) return finish()
        worker = Thread({
            try {
                session(port)
            } catch (_: IOException) {
                // Closing the channel leaves an incomplete group on the host. No retry.
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } finally {
                runOnUiThread { finish() }
            }
        }, "PlainControl").also { it.start() }
    }

    override fun onDestroy() {
        worker?.interrupt()
        try { connection?.close() } finally { super.onDestroy() }
    }

    private fun session(port: Int) {
        val root = resources.openRawResource(R.raw.plain_control).use {
            CertificateFactory.getInstance("X.509").generateCertificate(it)
        }
        val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("temporary", root)
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        val tls = SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }
        val socket = tls.socketFactory.createSocket() as SSLSocket
        connection = socket
        socket.use {
            it.soTimeout = 20000
            it.tcpNoDelay = true
            it.connect(InetSocketAddress("127.0.0.1", port), 4000)
            it.sslParameters = it.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            it.startHandshake()
            check(it.session.peerCertificates.first() == root)
            val input = DataInputStream(it.inputStream)
            val out = DataOutputStream(it.outputStream)
            out.write(PairingProvider.challenge)
            val endpoint = input.readInt()
            check(endpoint in 1024..65535 && endpoint != port)
            val busy = input.readBoolean()
            val ready = CountDownLatch(1)
            val load = if (busy) Thread({
                val t = System.nanoTime()
                ready.countDown()
                while (!Thread.currentThread().isInterrupted && System.nanoTime() - t < 130_000_000_000L) {}
            }, "PlainLoad").also { it.start() } else null
            var reader: FullRead? = null
            try {
                if (busy) check(ready.await(2, TimeUnit.SECONDS))
                lateinit var transport: CandidateTransport
                repeat(11) { index ->
                    check(!busy || load?.isAlive == true)
                    out.writeByte(index)
                    if (input.readUnsignedByte() != 49) return
                    val start = System.nanoTime()
                    if (index == 0) {
                        System.loadLibrary("local_smaps")
                        transport = CandidateTransport("127.0.0.1", endpoint)
                        reader = publicFullReader(applicationContext)
                    }
                    val response = measure(start, checkNotNull(reader), transport, input, out)
                    check(!busy || load?.isAlive == true)
                    out.write(response)
                }
            } finally {
                load?.interrupt()
                reader?.close()
                load?.join(2000)
                check(load?.isAlive != true)
            }
            out.writeByte(20)
            check(input.readUnsignedByte() == 21)
        }
    }
}

private fun measure(start: Long, reader: FullRead, transport: CandidateTransport,
                    input: DataInputStream, out: DataOutputStream): ByteArray {
    val clock = LongArray(6)
    clock[0] = start
    clock[1] = System.nanoTime()
    fun failure(status: Int): ByteArray {
        return byteArrayOf(status.toByte())
    }
    if (clock[1] - start >= 2_500_000_000L) return failure(1)
    val frame = try {
        reader.collect(start, 2_500_000_000L)
    } catch (failure: InterruptedException) {
        if (System.nanoTime() - start < 2_500_000_000L) throw failure
        return byteArrayOf(1)
    }
    clock[2] = System.nanoTime()
    check(frame.size in 1..16384)
    val decoded = CollectionDecoder.onlineFull(frame)
    val envelope = decoded.envelope
    check(envelope.plan == AndroidOnlineV2.VERSION)
    check(envelope.blocksList.map { it.itemId } == listOf(1,2,3,4,6,7,8,9,10,11,12,100))
    val resolved = envelope.blocksList.map { block ->
        if (block.hasPayload()) {
            val bound = Wire.boundSample(block.payload.toByteArray())
            check(bound.scanId == envelope.scanId && bound.domainsCount == 0)
            check(block.itemId == 2 || bound.groupsCount + bound.sharedCount == 0)
            FullAvailability.of(decoded.samples.getValue(block.itemId)).resolved.toByte()
        } else 0.toByte()
    }.toByteArray()
    val coverage = OnlineSdk.Coverage(decoded, OnlineSdk.Tier.L2)
    val bytes = envelope.toByteArray()
    clock[3] = System.nanoTime()
    if (clock[3] - start >= 2_500_000_000L) return failure(1)
    out.writeByte(50) // ask for an independent submission permit after collection
    val key = ByteArray(64).also { input.readFully(it) }
    val call = CandidateSubmission(transport, String(key, Charsets.US_ASCII), bytes)
    key.fill(0)
    clock[4] = System.nanoTime()
    if (clock[4] - start >= 2_500_000_000L) return failure(1)
    val budget = minOf(5_000_000_000L, 7_500_000_000L - (clock[4] - start))
    call.a(budget)
    if (call.d != 200 || call.e == null)
        return failure(if (System.nanoTime() - clock[4] >= budget) 1 else 2)
    val result = d.a(call.e, envelope.scanId.toByteArray(), OnlineSdk.Tier.L2, coverage)
    check(result.outputVersion == 2 && result.tier == OnlineSdk.Tier.L2 && result.coverage === coverage)
    check((result.decision == OnlineSdk.Decision.DECIDED) == (result.risk != null))
    clock[5] = System.nanoTime()
    if (clock[5] - start >= 7_500_000_000L) return failure(1)
    val data = ByteArrayOutputStream()
    DataOutputStream(data).use {
        it.writeByte(0)
        for (i in 1..5) it.writeLong(clock[i] - clock[i-1])
        it.writeLong(clock[5] - start)
        it.write(resolved)
        it.write(MessageDigest.getInstance("SHA-256").digest(call.e.toByteArray(Charsets.UTF_8)))
    }
    return data.toByteArray()
}
