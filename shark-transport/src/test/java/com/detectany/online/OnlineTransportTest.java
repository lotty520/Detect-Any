package com.detectany.online;

import java.io.IOException;
import okhttp3.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class OnlineTransportTest {
    @Test public void onlyBoundedUncompressedJsonReachesTheDecoder() throws IOException {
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
            var request = new Request.Builder().url("https://localhost/v6/collections")
                .post(RequestBody.create(new byte[1], null)).build();
            try (var response = client.build().newCall(request).execute()) {
                var summary = OnlineTransport.readSummary(response);
                if (mode.equals("ok")) assertEquals(1024,summary.length());
                else assertNull(mode,summary);
            }
        }
    }
}
