import com.detectany.engine.*;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** Ordered host-only metadata from the checksum-pinned v26 table. Never selected by the request. */
final class LocalProfile {
    static FullBatch.Profile read(DataInputStream in) throws IOException {
        var paths = new ArrayList<FullFacts.Target>();
        var properties = new ArrayList<FullFacts.Target>();
        for (int i = 0; i < 38; i++) {
            String id = in.readUTF(), grade = in.readUTF(), category = in.readUTF(), framework = in.readUTF();
            (i < 33 ? paths : properties).add(new FullFacts.Target(id, grade, category,
                framework.isEmpty() ? null : framework, FullFacts.Kind.valueOf(in.readUTF())));
        }
        var sockets = new ArrayList<EndpointFacts.Target>();
        for (int i = 0; i < 6; i++)
            sockets.add(new EndpointFacts.Target(in.readUTF(), in.readUTF(), in.readUTF(), in.readUTF(),
                in.readUTF().equals("file")));
        String minimum = in.readUTF(), provider = in.readUTF(), legacy = in.readUTF();
        String registration = in.readUTF(), framework = in.readUTF();
        var cas = new ArrayList<String>();
        for (int i = 0; i < 6; i++) cas.add(in.readUTF());
        var compilers = new ArrayList<MountLayoutFacts.Target>();
        for (int i = 0; i < 5; i++) compilers.add(new MountLayoutFacts.Target(in.readUTF(), in.readUTF()));
        var round = new MountRoundFacts.Profile(minimum.isEmpty() ? null : Integer.valueOf(minimum),
            minimum.isEmpty() ? List.of() : List.of("/dev","/proc","/sys"), cas);
        var layout = new MountLayoutFacts.Profile(round, provider, legacy, compilers);
        return new FullBatch.Profile(2601, paths, properties, layout, registration, framework,
            new EndpointFacts.Profile(sockets, false), new AppFacts.Profile(List.of()));
    }
}
