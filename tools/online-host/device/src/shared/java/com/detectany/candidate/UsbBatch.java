package com.detectany.candidate;

import android.os.ParcelFileDescriptor;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.DataInputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Only a separately provisioned batch has eleven distinct one-use credentials. */
public final class UsbBatch implements AutoCloseable {
    private final String[] tokens;
    private final Thread load;
    public final int port;

    public UsbBatch(String mode) throws Exception {
        var args = InstrumentationRegistry.getArguments();
        var nonce = args.getString("nonce");
        String group = args.getString("load", "single");
        if (!mode.equals(args.getString("mode")) || !nonce.matches("[0-9a-f]{32}")
                || !group.matches("single|idle|busy")) throw new IllegalArgumentException();
        port = Integer.parseInt(args.getString("quick"));
        tokens = new String[group.equals("single") ? 1 : 11];
        var automation = InstrumentationRegistry.getInstrumentation().getUiAutomation();
        try (var input = new DataInputStream(new ParcelFileDescriptor.AutoCloseInputStream(
                automation.executeShellCommand("cat /data/local/tmp/da-" + nonce + "/fixture")))) {
            byte[] key = new byte[64];
            for (int i = 0; i < tokens.length; i++) {
                input.readFully(key);
                tokens[i] = new String(key, StandardCharsets.US_ASCII);
            }
            if (input.read() != -1) throw new IllegalStateException();
        }
        if (group.equals("busy")) {
            var ready = new CountDownLatch(1);
            load = new Thread(() -> {
                long start = System.nanoTime();
                ready.countDown();
                while (!Thread.currentThread().isInterrupted() && System.nanoTime() - start < 95_000_000_000L) {}
            }, "BenchmarkLoad");
            load.start();
            if (!ready.await(2, TimeUnit.SECONDS)) {
                load.interrupt();
                throw new IllegalStateException();
            }
        } else load = null;
    }

    public int size() { return tokens.length; }
    public String token(int round) {
        if (load != null && !load.isAlive()) throw new IllegalStateException();
        return tokens[round];
    }
    public void close() throws InterruptedException {
        if (load != null) {
            load.interrupt();
            load.join(2000);
            if (load.isAlive()) throw new IllegalStateException();
        }
    }
}
