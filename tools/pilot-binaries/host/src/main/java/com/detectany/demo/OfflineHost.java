package com.detectany.demo;

import com.detectany.fixture.SyntheticFullProfile;
import com.detectany.evaluation.AndroidQuickEvaluation;
import com.detectany.protocol.Limits;
import com.detectany.session.MemorySession;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.List;

/** Test-only child JVM. One synthetic session on inherited pipes. No network or persistence. */
public final class OfflineHost {
    private static byte[] read(DataInputStream in) throws IOException {
        int size = in.readInt();
        if (size < 1 || size > Limits.PILOT.frame) throw new IOException("Frame size");
        byte[] data = new byte[size];
        in.readFully(data);
        return data;
    }

    private static void write(DataOutputStream out, byte[] data) throws IOException {
        if (data.length > Limits.PILOT.frame) throw new IOException("Frame size");
        out.writeInt(data.length);
        out.write(data);
        out.flush();
    }

    public static void main(String[] args) throws Exception {
        var owner = new MemorySession.Principal("fixture", "pilot");
        try (var input = new DataInputStream(System.in);
             var output = new DataOutputStream(System.out);
             var session = new MemorySession(owner, () -> 1L, MemorySession.Proof.NOT_NEEDED,
                     List.of(AndroidQuickEvaluation.profile(), SyntheticFullProfile.profile()))) {
            var opened = session.open(owner, read(input));
            if (!opened.hasGrant()) throw new IOException("No grant");
            // The parent test owns this process. Supply only the random binding fields
            // out of band. The client independently pins plan, configuration and time.
            var grant = opened.getGrant();
            grant.getSessionId().writeTo(output);
            grant.getScanId().writeTo(output);
            grant.getChallenge().writeTo(output);
            write(output, opened.toByteArray());
            for (int i = 0; i < 4; i++) {
                var response = session.submit(owner, opened.getRequestId(), read(input));
                write(output, response.toByteArray());
            }
        } catch (IOException e) {
            System.exit(2);
        }
    }
}
