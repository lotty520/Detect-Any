package com.detectany.demo;

import com.detectany.evaluation.AndroidQuickEvaluation;
import com.detectany.fixture.SyntheticFullProfile;
import com.detectany.http.SharkHttpService;
import com.detectany.session.MemorySession;
import java.io.DataOutputStream;
import com.sun.net.httpserver.HttpsServer;
import com.sun.net.httpserver.HttpsConfigurator;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/** Synthetic loopback fixture. Only the public certificate and port leave this process. */
public final class TlsHost {
    private static KeyStore identity(String password) throws Exception {
        Path dir = Files.createTempDirectory("shark-local");
        Path file = dir.resolve("identity.p12");
        try {
            var generate = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "loopback", "-storetype", "PKCS12", "-keystore", file.toString(),
                "-storepass:env", "TEST_PASSWORD", "-keyalg", "EC", "-dname", "CN=loopback",
                "-ext", "SAN=ip:127.0.0.1", "-validity", "1");
            generate.environment().put("TEST_PASSWORD", password);
            if (generate.start().waitFor() != 0) throw new IllegalStateException("Cannot create test identity");
            return KeyStore.getInstance(file.toFile(), password.toCharArray());
        } finally {
            Files.deleteIfExists(file);
            Files.delete(dir);
        }
    }

    public static void main(String[] args) throws Exception {
        byte[] token = System.in.readNBytes(32);
        if (token.length != 32) throw new IllegalStateException("Missing token");
        byte[] expected = HexFormat.of().formatHex(token).getBytes(StandardCharsets.US_ASCII);
        String password = UUID.randomUUID().toString();
        var store = identity(password);
        var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, password.toCharArray());
        var context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        var owner = new MemorySession.Principal("fixture", "pilot");
        try (var server = SharkHttpService.listenTls(new InetSocketAddress("127.0.0.1", 0),
                context, owner, (who, raw) -> owner.equals(who) &&
                    MessageDigest.isEqual(expected, raw.getBytes(StandardCharsets.US_ASCII)),
                MemorySession.Proof.NOT_NEEDED, List.of(AndroidQuickEvaluation.profile(), SyntheticFullProfile.profile()))) {
            var out = new DataOutputStream(System.out);
            byte[] cert = store.getCertificate("loopback").getEncoded();
            out.writeInt(server.port());
            out.writeInt(cert.length);
            out.write(cert);
            if (args.length == 0) {
                out.flush();
                System.in.read();
                return;
            }
            // Dedicated negative peer. A redirect or retry changes the observed sequence.
            var errors = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 4);
            errors.setHttpsConfigurator(new HttpsConfigurator(context));
            var requests = new java.util.concurrent.atomic.AtomicInteger();
            errors.createContext("/", exchange -> {
                try (exchange) {
                    exchange.getRequestBody().readNBytes(1024);
                    switch (requests.incrementAndGet()) {
                        case 1 -> {
                            exchange.getResponseHeaders().set("Location", "/redirect");
                            exchange.sendResponseHeaders(307, -1);
                        }
                        case 2 -> {
                            exchange.getResponseHeaders().set("Retry-After", "0");
                            exchange.sendResponseHeaders(503, -1);
                        }
                        default -> {
                            try { Thread.sleep(4500); }
                            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
                            exchange.sendResponseHeaders(500, -1);
                        }
                    }
                }
            });
            try (var receiver = SharkHttpService.listenCollections(new InetSocketAddress("127.0.0.1", 0),
                    context, owner, (who, raw) -> owner.equals(who) &&
                        MessageDigest.isEqual(expected, raw.getBytes(StandardCharsets.US_ASCII)), 47, decoded -> {
                        if (decoded.samples.isEmpty()) throw new IllegalStateException("Missing synthetic data");
                        if (decoded.envelope.getPlan().getPlanId() == 1 &&
                            !(decoded.samples.get(11) instanceof com.detectany.protocol.v1.PathBatch))
                            throw new IllegalStateException("Missing L1 paths");
                        if (decoded.envelope.getPlan().getPlanId() == 2 &&
                            !(decoded.samples.get(1) instanceof com.detectany.protocol.platformtrial.FullPaths))
                            throw new IllegalStateException("Missing L2 paths");
                    })) {
                errors.start();
                out.writeInt(receiver.port());
                out.writeInt(errors.getAddress().getPort());
                out.flush();
                System.in.read();
            } finally {
                errors.stop(0);
            }
        }
    }
}
