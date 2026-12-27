import com.detectany.engine.CollectionResultV1;
import com.detectany.engine.OnlineDecision;
import com.detectany.fixture.OnlineProfile;
import com.detectany.http.SharkHttpService;
import com.detectany.session.MemorySession;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/** Loopback test process. Never receives a real profile, device input or production key. */
public final class OnlineDeviceHost {
    private static final class Check implements Consumer<CollectionResultV1> {
        private final String expected;
        private final AtomicInteger calls = new AtomicInteger();
        Check(Path path) throws Exception {
            expected = Files.readString(path).replaceAll("\\s","");
        }
        public void accept(CollectionResultV1 result) {
            if (calls.incrementAndGet() != 1 || !expected.equals(result.toJson().replaceAll("\\s","")))
                throw new IllegalStateException("Unexpected business output");
        }
    }

    private static boolean matches(byte[] expected, String raw) {
        return MessageDigest.isEqual(expected,raw.getBytes(StandardCharsets.US_ASCII));
    }

    public static void main(String[] args) throws Exception {
        var quick = new Check(Path.of(args[0],"hit.json"));
        var full = new Check(Path.of(args[0],"full.json"));
        byte[] a = System.in.readNBytes(64), b = System.in.readNBytes(64);
        if (a.length != 64 || b.length != 64) throw new IllegalArgumentException("Credentials");
        var file = Path.of(args[1],"test.p12");
        var password = UUID.randomUUID().toString();
        var keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"),"bin","keytool").toString(),
            "-genkeypair","-alias","test","-storetype","PKCS12","-keystore",file.toString(),
            "-storepass:env","TEST_PASSWORD","-keyalg","EC","-dname","CN=loopback",
            "-ext","SAN=ip:127.0.0.1","-validity","1");
        keytool.environment().put("TEST_PASSWORD",password);
        if (keytool.start().waitFor() != 0) throw new IllegalStateException("Test identity");
        var store = KeyStore.getInstance(file.toFile(),password.toCharArray());
        Files.delete(file);
        var km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(store,password.toCharArray());
        var context = SSLContext.getInstance("TLS");
        context.init(km.getKeyManagers(),null,null);
        var q = new MemorySession.Principal("synthetic","integrity");
        var f = new MemorySession.Principal("synthetic","full");
        var addr = new InetSocketAddress("127.0.0.1",0);
        try (var l1 = SharkHttpService.listenOnline(addr,context,q,
                 (who,raw) -> q.equals(who) && matches(a,raw),OnlineDecision.Policy.QUICK,quick);
             var l2 = SharkHttpService.listenOnlineFull(addr,context,f,
                 (who,raw) -> f.equals(who) && matches(b,raw),OnlineProfile.create(),OnlineDecision.Policy.FULL,full)) {
            var out = new DataOutputStream(System.out);
            var cert = store.getCertificate("test").getEncoded();
            out.writeInt(l1.port());
            out.writeInt(l2.port());
            out.writeInt(cert.length);
            out.write(cert);
            out.flush();
            if (System.in.read() == 1 && (quick.calls.get() != 1 || full.calls.get() != 1))
                throw new IllegalStateException("Callback count");
        }
    }
}
