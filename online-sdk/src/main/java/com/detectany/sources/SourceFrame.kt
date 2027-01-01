package com.detectany.sources

import com.detectany.next.NextFrame
import com.detectany.protocol.ObservationV4
import com.detectany.protocol.ObservationV4.*
import java.io.IOException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Collections
import java.util.EnumMap

/** Order is part of the 5002 wire contract. No rule IDs, targets, grades or weights. */
enum class Input(val key:String) {
    VPN("vpn"), OWNER("owner"), SOURCES("sources"), TELEPHONY("telephony"), SLOTS("slots"),
    SIM("sim"), NETWORK("network"), OPERATOR("operatorBlank"), COUNTRY("country"), ZONE("zone"),
    LOCALE("locale"), PRESENT("present"), LEVEL("level"), VOLTAGE("voltage"), TEMPERATURE("temperature"),
    SUPPLY("emptySupply"), PROCESS("process"), RUNTIME("runtime"), THREADS("threads0")
}

enum class Access(val code:Int) {
    AVAILABLE(1), RESTRICTED(2), UNAVAILABLE(3), SKIPPED(4), PARTIAL(5), UNKNOWN(6);
    companion object {
        fun parse(code:Int)=requireNotNull(entries.singleOrNull { it.code==code })
    }
}

/** One instance per already consented round. Never repeat a reader to diagnose a failed read. */
class ReadWindow(private val permitted:()->Boolean) {
    private val states=EnumMap<Input,Access>(Input::class.java)
    private val started=java.util.EnumSet.noneOf(Input::class.java)
    @Volatile private var closed=false
    private fun open() {
        check(!closed)
        if(Thread.currentThread().isInterrupted || !permitted()) {
            closed=true
            throw java.util.concurrent.CancellationException()
        }
    }
    @Synchronized private fun begin(input:Input) {
        open()
        check(started.add(input))
    }
    @Synchronized private fun complete(input:Input,state:Access) {
        open()
        states[input]=state
    }
    fun record(input:Input,state:Access) {
        begin(input)
        complete(input,state)
    }
    fun <T:Any> read(input:Input,reader:()->T?):T? {
        begin(input)
        val result=try { reader() }
        catch(e:java.util.concurrent.CancellationException) { closed=true; throw e }
        catch(e:InterruptedException) { closed=true; Thread.currentThread().interrupt(); throw e }
        catch(e:java.io.InterruptedIOException) { closed=true; throw e }
        catch(_:SecurityException) { complete(input,Access.RESTRICTED); return null }
        catch(_:IOException) { complete(input,Access.UNAVAILABLE); return null }
        complete(input,if(result==null) Access.UNKNOWN else Access.AVAILABLE)
        return result
    }
    @Synchronized fun finish():Map<Input,Access> {
        open()
        closed=true
        require(states.size==Input.entries.size)
        return Collections.unmodifiableMap(EnumMap(states))
    }
}

/** Distinct outer framing. Only the body layout is shared with the previous codec. */
object SourceFrame {
    const val PLAN=5002
    const val VERSION=6
    const val TYPE="application/vnd.detectany.observations-v6"
    private const val MAGIC=0x44414f06
    private const val PREFIX=6
    private const val BODY_CODEC=0x44414f05

    class Packet(frame:NextFrame.Frame, states:Map<Input,Access>) {
        val frame=NextFrame.Frame(Collections.unmodifiableMap(EnumMap<Field,Reading>(Field::class.java)
            .apply { putAll(frame.readings) }),frame.matchedPort,frame.timing)
        val access:Map<Input,Access> = Collections.unmodifiableMap(EnumMap<Input,Access>(Input::class.java)
            .apply { putAll(states) })
    }

    /** Drop only read-time defaults. The decoder never repairs contradictory incoming data. */
    fun captured(frame:NextFrame.Frame,states:Map<Input,Access>):Packet {
        val original=Packet(frame,states)
        val posture=original.frame.readings[Field.POSTURE] ?: return original
        if(posture.rows.isEmpty()) return original
        val unavailable=listOf(Input.SIM,Input.NETWORK,Input.OPERATOR).filter {
            original.access.getValue(it) in setOf(Access.RESTRICTED,Access.UNAVAILABLE,Access.UNKNOWN)
        }.associateBy { it.key }
        if(unavailable.isEmpty()) return original
        val rows=posture.rows.filter { row ->
            val input=unavailable[row.key()] ?: return@filter true
            require(row.value().decodeToString(throwOnInvalidSequence=true)==
                if(input==Input.OPERATOR) "true" else "-")
            false
        }
        require(rows.isNotEmpty() && posture.state in setOf(State.COMPLETE,State.PARTIAL))
        val updated=original.frame.readings+(Field.POSTURE to Reading(State.PARTIAL,rows))
        return Packet(NextFrame.Frame(updated,frame.matchedPort,frame.timing),original.access)
    }

    private fun header(level:Int,states:Map<Input,Access>):ByteArray {
        require(level in 1..3)
        val count=if(level==1) 0 else Input.entries.size
        require(states.size==count)
        val block=ByteBuffer.allocate(PREFIX+count).putInt(MAGIC).putShort(PLAN.toShort())
        if(level>1) for(k in Input.entries) block.put(states.getValue(k).code.toByte())
        return block.array()
    }

    fun encode(level:Int,round:ByteArray,packet:Packet):ByteArray {
        val prefix=header(level,packet.access)
        val body=NextFrame.encode(level,round,packet.frame)
        try {
            val envelope=ByteBuffer.wrap(body)
            require(envelope.int==BODY_CODEC && envelope.short.toInt()==NextFrame.PLAN)
            val size=prefix.size+body.size-PREFIX
            require(size<=ObservationV4.limit(level))
            return ByteBuffer.allocate(size).put(prefix).put(envelope).array()
        } finally { body.fill(0) }
    }

    fun decode(level:Int,round:ByteArray,bytes:ByteArray):Packet {
        val count=if(level==1) 0 else Input.entries.size
        require(level in 1..3 && bytes.size in (PREFIX+count+1)..ObservationV4.limit(level))
        val input=ByteBuffer.wrap(bytes)
        require(input.int==MAGIC && input.short.toInt()==PLAN)
        val states=EnumMap<Input,Access>(Input::class.java)
        if(level>1) for(k in Input.entries) states[k]=Access.parse(input.get().toInt())
        val body=ByteBuffer.allocate(bytes.size-count).putInt(BODY_CODEC)
            .putShort(NextFrame.PLAN.toShort()).put(input).array()
        return try { Packet(NextFrame.decode(level,round,body),states) } finally { body.fill(0) }
    }

    // Proof and timing do not exist at challenge creation. Bind all independent read statuses.
    fun challenge(token:String,round:ByteArray,packet:Packet):ByteArray =
        challenge(token,round,packet.frame.readings,packet.frame.matchedPort,packet.access)

    fun challenge(token:String,round:ByteArray,readings:Map<Field,Reading>,port:Int?,access:Map<Input,Access>):ByteArray {
        val prefix=header(3,access)
        val underlying=NextFrame.challenge(token,round,readings,port)
        try {
            val digest=MessageDigest.getInstance("SHA-256")
            digest.update("DetectAny/L3/v6/".encodeToByteArray())
            digest.update(prefix)
            return digest.digest(underlying)
        } finally { underlying.fill(0) }
    }
}
