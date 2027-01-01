package com.detectany.online;

import java.io.IOException;
import okhttp3.*;

/** Strict response framing for the single v6 submission. */
final class OnlineTransport {
    static final int MAX_SUMMARY_BYTES = 1024;
    static String readSummary(Response response) throws IOException {
        if (response.header("Content-Encoding") != null || response.header("Transfer-Encoding") != null
                || response.headers("Content-Type").size() != 1
                || !"application/json".equalsIgnoreCase(response.header("Content-Type"))
                || response.headers("Content-Length").size() != 1
                || !response.header("Content-Length", "").matches("[1-9][0-9]{0,3}"))
            return null;
        int length = Integer.parseInt(response.header("Content-Length"));
        ResponseBody body = response.body();
        if (length > MAX_SUMMARY_BYTES || body == null || body.contentLength() != length)
            return null;
        byte[] bytes = body.source().readByteArray(length);
        if (!body.source().exhausted()) return null;
        return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
    }
}
