package com.detectany.online;

import com.detectany.online.OnlineSdk.*;
import com.detectany.protocol.ObservationV4.*;
import com.detectany.sources.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.atomic.*;
import java.util.zip.GZIPInputStream;
import okhttp3.*;
import okio.Buffer;
import org.junit.Test;
import static org.junit.Assert.*;

public class UploadSessionTest {
    private Receipt run(String mode) { return run(mode, ScanConsent.candidate(Tier.L2)); }

    static Receipt run(String mode, ScanConsent review) {
        Tier tier=review.tier;
        AtomicInteger calls=new AtomicInteger();
        assertTrue(review.approve());
        OkHttpClient.Builder http=new OkHttpClient.Builder().addInterceptor(chain->{
            Request request=chain.request();
            assertTrue(request.isHttps());
            Response.Builder reply=new Response.Builder().protocol(Protocol.HTTP_1_1).request(request).message("synthetic");
            if(calls.incrementAndGet()==1) {
                assertEquals(0,request.body().contentLength());
                if (!mode.equals("missing")) reply.addHeader("X-Shark-Upload",mode.equals("unknown")?"g9":"g1");
                if(mode.equals("duplicate")) reply.addHeader("X-Shark-Upload","g1");
                return reply.code(200).header("Content-Type","text/plain").header("Content-Length","43")
                    .body(ResponseBody.create((mode.equals("invalid")?"!":"q").repeat(43).getBytes(),null)).build();
            }
            assertEquals(2,calls.get());
            RequestBody body=request.body();
            assertTrue(body.isOneShot());
            assertNull(request.header("Content-Encoding"));
            if(mode.equals("interrupted")) {
                okio.Sink sink=new okio.ForwardingSink(new Buffer()) {
                    int writes;
                    @Override public void write(Buffer buf,long count) throws IOException {
                        if(++writes>1) throw new IOException("interrupted");
                        super.write(buf,count);
                    }
                };
                body.writeTo(okio.Okio.buffer(sink));
                fail();
            }
            Buffer data=new Buffer();
            body.writeTo(data);
            assertEquals(body.contentLength(),data.size());
            assertThrows(IOException.class,()->body.writeTo(data));
            if(mode.equals("disconnect")) throw new IOException("no headers");
            if(mode.equals("gzip") && tier!=Tier.L1) {
                assertEquals(Upload.TYPE,body.contentType().toString());
                assertEquals(0,data.readByte());
                int size=data.readInt();
                byte[] raw=new GZIPInputStream(data.inputStream()).readAllBytes();
                assertEquals(size,raw.length);
                assertTrue(size>body.contentLength());
                SourceFrame.INSTANCE.decode(tier==Tier.L3?3:2,review.round(),raw);
            } else assertEquals(SourceFrame.TYPE,body.contentType().toString());
            return reply.code(400).body(ResponseBody.create(new byte[0],null)).build();
        });
        CandidateSession session=new CandidateSession(review,tier,http);
        Receipt r=session.submit(()->new CandidateSession.Source() {
            public Map<Input,Access> access() {
                Map<Input,Access> states=new EnumMap<>(Input.class);
                for(Input input:Input.values())states.put(input,Access.UNKNOWN);
                return states;
            }
            public Reading read(Field field) {
                assertNotEquals("invalid",mode);
                if(field==Field.PROPERTY) {
                    List<Row> rows=new ArrayList<>();
                    Random random=new Random(42);
                    for(int i=0;i<24;i++) {
                        byte[] chars=new byte[2048];
                        for(int j=0;j<chars.length;j++) chars[j]=(byte)('a'+random.nextInt(26));
                        rows.add(new Row("p:"+i,chars));
                    }
                    return new Reading(State.COMPLETE,rows);
                }
                return new Reading(State.UNAVAILABLE,List.of());
            }
            public void close() {}
        });
        assertEquals(mode.equals("invalid")?1:2,calls.get());
        return r;
    }

    @Test public void negotiated() {
        for(String mode:List.of("missing","duplicate","unknown","gzip")) {
            assertEquals(Delivery.REJECTED,run(mode).delivery);
        }
        assertEquals(Delivery.NOT_SENT,run("invalid").delivery);
        assertEquals(Delivery.REJECTED,run("gzip",ScanConsent.candidate(Tier.L1)).delivery);
        for(Tier tier:List.of(Tier.L2,Tier.L3)) {
            assertEquals(Delivery.REJECTED,run("gzip",ScanConsent.candidate(tier)).delivery);
            assertEquals(Delivery.REJECTED,run("gzip",ScanConsent.candidate(tier,ms -> {
                throw new AssertionError("Compression must not invoke another reader");
            })).delivery);
        }
    }

    @Test public void ticketScopeAndIncompressibleData() {
        String id="ab".repeat(32);
        for(String offer:List.of("g1","g1+m1","g1+c1-"+id,"g1+m1+c1-"+id))
            assertEquals(offer,Upload.offer(List.of(offer)));
        for(String malformed:List.of("","g1, g1","g1+m1+m1","g1+c1-"+id+"0","g1+c1-"+id.toUpperCase(Locale.ROOT)))
            assertNull(Upload.offer(List.of(malformed)));
        byte[] raw=new byte[65536];
        new Random(72).nextBytes(raw);
        byte[] original=raw.clone();
        Upload work=new Upload(raw,900000000,()->true,()->0);
        work.choose(2,"g1",null);
        assertSame(raw,work.best);
        assertArrayEquals(original,raw);
    }

    @Test public void partialAndUnknown() {
        assertEquals(Delivery.UNKNOWN,run("interrupted").delivery);
        assertEquals(Delivery.UNKNOWN,run("disconnect").delivery);
    }

    @Test public void budgetAndGrowth() {
        byte[] raw=new byte[65536];
        Upload.Stats stats=new Upload.Stats();
        for(long deadline:new long[]{1,Upload.RESERVE}) {
            Upload u=new Upload(raw,deadline,()->true,()->0);
            u.choose(2,"g1",stats);
            assertSame(raw,u.best);
            assertEquals("budget",stats.status);
        }
        for(int tick:new int[]{1,4,6}) {
            AtomicInteger clock=new AtomicInteger();
            Upload u=new Upload(raw,900000000,()->true,()->clock.getAndIncrement()>=tick?Upload.BUDGET:0);
            u.choose(2,"g1",stats);
            assertSame(raw,u.best);
            assertTrue(u.budgetHit);
        }
        Upload tiny=new Upload(new byte[4],900000000,()->true,()->0);
        tiny.choose(2,"g1",stats);
        assertEquals("raw",tiny.name);
        assertEquals(4,tiny.best.length);
        Upload cancelled=new Upload(raw,900000000,()->false,()->0);
        assertThrows(java.util.concurrent.CancellationException.class,()->cancelled.choose(2,"g1",stats));
        assertNull(Upload.offer(List.of("g1+m1+c1-INVALID")));
    }
}
