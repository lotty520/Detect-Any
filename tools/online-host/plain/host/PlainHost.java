import com.detectany.engine.*;
import com.detectany.http.SharkHttpService;
import com.detectany.session.MemorySession;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.security.KeyStore;
import javax.net.ssl.*;

public final class PlainHost {
    public static void main(String[] args) throws Exception {
        var in = new DataInputStream(System.in);
        var out = new DataOutputStream(System.out);
        var password = in.readUTF().toCharArray();
        var store = KeyStore.getInstance(Path.of(args[0], "host.p12").toFile(), password);
        var km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(store, password);
        var tls = SSLContext.getInstance("TLS");
        tls.init(km.getKeyManagers(), null, null);
        var address = new InetSocketAddress("127.0.0.1", Integer.parseInt(args[1]));
        var principal = new MemorySession.Principal("plain-local", "integrity");
        var profile = LocalProfile.read(in);
        try (var listener = SharkHttpService.listenOnlineFull(address, tls, principal,
                (who,raw) -> principal.equals(who) && PlainTrace.authorize(raw),
                profile, OnlineDecision.Policy.FULL, PlainTrace::consumed)) {
            out.writeInt(listener.port());
            out.flush();
            for (;;) {
                switch (in.read()) {
                    case -1: case 0: return;
                    case 1:
                        PlainTrace.arm(in.readNBytes(64));
                        out.writeByte(1);
                        break;
                    case 2:
                        PlainTrace.write(out);
                        break;
                    default: throw new IllegalArgumentException();
                }
                out.flush();
            }
        }
    }
}
