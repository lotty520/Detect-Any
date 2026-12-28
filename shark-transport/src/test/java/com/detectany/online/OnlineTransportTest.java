package com.detectany.online;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLHandshakeException;
import okhttp3.*;
import org.junit.Test;
import static org.junit.Assert.*;
import static com.detectany.online.OnlineTransport.Delivery.*;

public class OnlineTransportTest {
    @Test public void onlyBoundedUncompressedJsonReachesTheDecoder() {
        for (String mode : new String[]{"ok","large","empty","length","duplicate","compressed","chunked","type"}) {
            var client = new OkHttpClient.Builder().addInterceptor(chain -> {
                chain.request().body().writeTo(new okio.Buffer());
                int n = mode.equals("large") ? 1025 : mode.equals("empty") ? 0 : 1024;
                var reply = new Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                    .code(200).message("test").body(ResponseBody.create(new byte[n],null))
                    .header("Content-Type",mode.equals("type") ? "text/plain" : "application/json")
                    .header("Content-Length",mode.equals("length") ? "1023" : Integer.toString(n));
                if (mode.equals("duplicate")) reply.addHeader("Content-Length","1024");
                if (mode.equals("compressed")) reply.addHeader("Content-Encoding","gzip");
                if (mode.equals("chunked")) reply.addHeader("Transfer-Encoding","chunked");
                return reply.build();
            });
            var transport = new OnlineTransport("localhost",443,client);
            var request = transport.new Submission("token", new byte[1]);
            assertEquals(mode, mode.equals("ok") ? ACCEPTED : UNKNOWN, request.execute(1_000_000_000L));
            if (!mode.equals("ok")) assertNull(request.summary());
        }
    }

    @Test public void noReplayOrFalseReceipt() {
        for (int code : new int[]{-3,-2,-1,200,204,301,307,400,401,408,413,500,503}) {
            var hits = new AtomicInteger();
            var client = new OkHttpClient.Builder().addInterceptor(chain -> {
                assertEquals("/v2/collections", chain.request().url().encodedPath());
                assertEquals("2", chain.request().header("X-Summary-Version"));
                assertNull(chain.request().header("X-Request-Id"));
                assertEquals(1, hits.incrementAndGet());
                if (code == -3) throw new IOException("offline");
                if (code == -2) throw new SSLHandshakeException("untrusted");
                assertTrue(chain.request().body().isOneShot());
                chain.request().body().writeTo(new okio.Buffer());
                if (code == -1) throw new java.net.SocketTimeoutException();
                return new Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                    .code(code).message("test").body(ResponseBody.create(new byte[0],null)).build();
            });
            var origin = new OnlineTransport("localhost",443,client);
            var request = origin.new Submission("token", new byte[1]);
            var expected = code < -1 ? NOT_SENT :
                code == 401 || code == 400 || code == 413 ? REJECTED : UNKNOWN;
            assertEquals(expected, request.execute(1_000_000_000L));
            assertEquals(Math.max(0, code), request.httpStatus());
            assertEquals(1, hits.get());
            assertEquals(code < -1 ? NOT_SENT : UNKNOWN, request.cancel());
            assertEquals(NOT_SENT, origin.new Submission("token",new byte[1]).execute(0));
            assertEquals(1, hits.get());
        }
    }
}
