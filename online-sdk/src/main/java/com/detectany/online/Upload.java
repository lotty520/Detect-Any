package com.detectany.online;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.zip.CRC32;
import java.util.zip.Deflater;

/** Per-call work only. A soft stop discards the incomplete candidate, never retries a request. */
final class Upload {
    static final String TYPE = "application/vnd.detectany.upload-v1";
    static final long BUDGET = 100_000_000L, RESERVE = 50_000_000L;
    interface Clock { long now(); }
    interface Active { boolean get(); }
    static final class Stop extends RuntimeException {
        Stop() { super(null, null, false, false); }
    }
    static final class Buffer extends ByteArrayOutputStream {
        final int limit;
        Buffer(int limit) { this.limit = limit; }
        private void space(int n) { if (n < 0 || n > limit-count) throw new Stop(); }
        @Override public void write(int value) { space(1); super.write(value); }
        @Override public void write(byte[] b,int off,int n) { space(n); super.write(b,off,n); }
        void bytes(byte[] b) { write(b,0,b.length); }
        void u16(int v) { if ((v & ~65535)!=0) throw new Stop(); write(v>>>8); write(v); }
        void u32(int v) { u16(v>>>16); u16(v&65535); }
        void little(int v) { u32(Integer.reverseBytes(v)); }
        void wipe() { Arrays.fill(buf,(byte)0); reset(); }
        void append(Buffer other) { write(other.buf,0,other.count); }
        void patchRows(int pos,int n) { ByteBuffer.wrap(buf).putShort(pos,(short)n); }
        void patchCount(int pos,int n) { ByteBuffer.wrap(buf).putInt(pos,n); }
        String text() { return new String(buf,0,count,java.nio.charset.StandardCharsets.UTF_8); }
    }

    static String offer(List<String> values) {
        if (values.size()!=1) return null;
        String h=values.get(0);
        return h.length()<=73 && h.matches("g1(\\+m1)?(\\+c1-[0-9a-f]{64})?") ? h : null;
    }

    // Optional internal instrumentation. Public sessions do not collect write metrics.
    static final class Stats {
        long encoded=-1, compression=-1, written=-1, writeUs=-1, responseWait=-1;
        long writeStart, writeEnd;
        String mode="—", status="not-started";
        synchronized void start() { writeStart=System.nanoTime(); written=0; }
        synchronized void progress(int n) { written+=n; }
        synchronized void finish() {
            writeEnd=System.nanoTime();
            writeUs=(writeEnd-writeStart)/1000;
        }
        synchronized void headers() {
            if (writeUs>=0) responseWait=(System.nanoTime()-writeEnd)/1000;
        }
        synchronized void selected(Upload u, long us, String reason) {
            encoded=u.best.length;
            mode=u.name;
            compression=us;
            status=reason;
        }
        synchronized long[] snapshot(long[] stages) {
            long[] t=Arrays.copyOf(stages,14);
            t[9]=encoded; t[10]=compression; t[11]=written; t[12]=writeUs; t[13]=responseWait;
            return t;
        }
    }

    private final Clock clock;
    private final Active active;
    private final long hard;
    private long soft;
    private final byte[] raw;
    byte[] best;
    String name="raw";
    boolean budgetHit;

    Upload(byte[] raw, long deadline, Active active, Clock clock) {
        this.best=this.raw=raw;
        this.hard=deadline;
        this.active=active;
        this.clock=clock;
    }
    void check() {
        long now=clock.now();
        if (now-hard>=0 || !active.get()) throw new CancellationException();
        if (now-soft>=0) { budgetHit=true; throw new Stop(); }
    }
    void choose(int level,String header,Stats stats) {
        if (header==null || level==1) {
            if (stats!=null) stats.selected(this,-1,"unsupported");
            return;
        }
        long start=clock.now();
        soft=start+Math.min(BUDGET,hard-start-RESERVE);
        String status="complete";
        try {
            check();
            compress(raw,0,null);
            check();
            if (!header.equals("g1")) Structure.encode(this,raw,level,header);
        } catch (Stop stopped) {
            status=budgetHit?"budget":"limit";
        } catch (CancellationException e) {
            status="cancelled";
            throw e;
        } finally {
            if (stats!=null) stats.selected(this,(clock.now()-start)/1000,status);
        }
    }

    void compress(byte[] data,int flags,byte[] id) {
        Buffer out=new Buffer(best.length-1);
        Deflater zip=new Deflater(6,true);
        byte[] tmp=new byte[8192];
        CRC32 crc=new CRC32();
        try {
            out.write(flags);
            out.u32(raw.length);
            if ((flags&1)!=0) out.bytes(id);
            out.bytes(new byte[]{31,-117,8,0,0,0,0,0,0,-1});
            for(int i=0;i<data.length;i+=16384) {
                check();
                int count=Math.min(data.length-i,16384);
                crc.update(data,i,count);
                zip.setInput(data,i,count);
                while(!zip.needsInput()) {
                    check();
                    out.write(tmp,0,zip.deflate(tmp));
                }
            }
            zip.finish();
            while(!zip.finished()) {
                check();
                out.write(tmp,0,zip.deflate(tmp));
            }
            out.little((int)crc.getValue());
            out.little(data.length);
            check();
            byte[] candidate=out.toByteArray();
            try {
                check();
            } catch (RuntimeException e) {
                Arrays.fill(candidate,(byte)0);
                throw e;
            }
            clear();
            best=candidate;
            name=new String[]{"g1","g1+c1","g1+m1","g1+m1+c1"}[flags];
        } catch (Stop stop) {
            if (budgetHit) throw stop;
            // The running length already reached the current winner.
        } finally {
            zip.end();
            out.wipe();
            Arrays.fill(tmp,(byte)0);
        }
    }
    void clear() { if (best!=raw) Arrays.fill(best,(byte)0); }
}
