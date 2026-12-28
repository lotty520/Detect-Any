import com.detectany.engine.CollectionResultV1;
import com.detectany.engine.OnlineDecision;
import com.detectany.fixture.OnlineProfile;
import com.detectany.http.SharkHttpService;
import com.detectany.session.MemorySession;
import java.io.DataOutputStream;
import java.io.DataInputStream;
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

/** Temporary loopback listeners. Default mode only accepts the synthetic reference outputs. */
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

    private static final class LocalCheck implements Consumer<CollectionResultV1> {
        final AtomicInteger requests = new AtomicInteger();
        final AtomicInteger calls = new AtomicInteger();
        final boolean full;
        LocalCheck(boolean full) { this.full = full; }

        private static void require(boolean valid) {
            if (!valid) throw new IllegalStateException("Invalid local business output");
        }

        public void accept(CollectionResultV1 result) {
            require(calls.incrementAndGet() == 1);
            validate(result);
        }
        void validate(CollectionResultV1 result) {
            int version = full ? 2 : 1;
            require(result.outputVersion == 1 && result.platform.equals("ANDROID") && result.tier.equals("L"+version));
            require(result.plan.id == version && result.plan.version == version && result.plan.registryVersion == version
                && result.plan.configVersion == (full ? 2601 : 1)
                && result.policyVersion.equals("android-l"+version+"-v26-r4"));
            require(result.scanId.matches("[a-f0-9]{32}"));
            boolean decided = result.risk != null;
            if (decided) require(result.decision.status.equals("DECIDED")
                && result.risk.score >= 0 && result.risk.score <= 100);
            else require(full && result.decision.status.equals("NO_DECISION"));
            int[] ids = full ? new int[]{1,2,3,4,6,7,8,9,10,11,12,100} : new int[]{11,12,13,14};
            int[] limits = full ? new int[]{33,2,13,3,4,6,10,5,3,3,7,3} : new int[]{4,16,6,1};
            require(result.items.size() == limits.length && result.coverage.planned == limits.length);
            for (int i = 0; i < limits.length; i++) {
                var item = result.items.get(i);
                require(item.itemId == ids[i] && item.observations.size() <= 1);
                for (var obs : item.observations)
                    require(obs.key.equals("resolved") && obs.type.equals("INTEGER") && obs.unit.equals("COUNT")
                        && obs.value >= 0 && obs.value <= limits[i]);
            }
            String json = result.toJson(), summary = result.clientSummaryJson(2);
            require(json.contains(result.policyVersion) && json.contains(result.scanId)
                && json.contains("\"riskCodes\":") == decided && json.contains("\"items\":[")
                && summary.contains(result.scanId) && summary.contains("\"categories\":[") == decided
                && !summary.contains("riskCodes") && !summary.contains("items"));
        }
    }

    public static void main(String[] args) throws Exception {
        boolean batch = args.length == 4 && args[3].equals("benchmark");
        boolean mode = args.length == 3 || batch;
        boolean localFull = mode && args[2].equals("local-l2");
        boolean local = localFull || mode && args[2].equals("local-l1");
        if (!local && args.length != 2) throw new IllegalArgumentException("Unknown test mode");
        byte[] a = System.in.readNBytes(64);
        if (a.length != 64) throw new IllegalArgumentException("Credentials");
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
        var addr = new InetSocketAddress("127.0.0.1",0);
        var out = new DataOutputStream(System.out);
        var cert = store.getCertificate("test").getEncoded();
        if (local) {
            var owner = new MemorySession.Principal("usb-local","integrity");
            var check = new LocalCheck(localFull);
            if (batch) bench.Bench.prepare(a);
            java.util.function.BiPredicate<MemorySession.Principal,String> authorize =
                (who,raw) -> owner.equals(who) && (batch ? bench.Bench.authorize(raw)
                    : matches(a,raw) && check.requests.incrementAndGet() == 1);
            Consumer<CollectionResultV1> consumer = batch ? check::validate : check;
            try (var listener = localFull
                    ? SharkHttpService.listenOnlineFull(addr,context,owner,authorize,
                        LocalProfile.read(new DataInputStream(System.in)),OnlineDecision.Policy.FULL,consumer)
                    : SharkHttpService.listenOnline(addr,context,owner,authorize,OnlineDecision.Policy.QUICK,consumer)) {
                out.writeInt(listener.port());
                out.writeInt(0);
                out.writeInt(cert.length);
                out.write(cert);
                out.flush();
                if (System.in.read() == 1) {
                    if (batch) bench.Bench.report();
                    else if (check.requests.get() != 1 || check.calls.get() != 1)
                        throw new IllegalStateException("Local callback count");
                }
            }
            return;
        }
        byte[] b = System.in.readNBytes(64);
        if (b.length != 64) throw new IllegalArgumentException("Credentials");
        var quick = new Check(Path.of(args[0],"hit.json"));
        var full = new Check(Path.of(args[0],"full.json"));
        var q = new MemorySession.Principal("synthetic","integrity");
        var f = new MemorySession.Principal("synthetic","full");
        var quickRequests = new AtomicInteger();
        var fullRequests = new AtomicInteger();
        try (var l1 = SharkHttpService.listenOnline(addr,context,q,
                 (who,raw) -> quickRequests.incrementAndGet() == 1 && q.equals(who) && matches(a,raw),
                 OnlineDecision.Policy.QUICK,quick);
             var l2 = SharkHttpService.listenOnlineFull(addr,context,f,
                 (who,raw) -> fullRequests.incrementAndGet() <= 2 && f.equals(who) && matches(b,raw),
                 OnlineProfile.create(),OnlineDecision.Policy.FULL,full)) {
            out.writeInt(l1.port());
            out.writeInt(l2.port());
            out.writeInt(cert.length);
            out.write(cert);
            out.flush();
            if (System.in.read() == 1 && (quick.calls.get() != 1 || full.calls.get() != 1
                    || quickRequests.get() != 1 || fullRequests.get() != 2))
                throw new IllegalStateException("Unexpected synthetic request or callback count");
        }
    }
}
