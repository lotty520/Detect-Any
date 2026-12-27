package com.detectany.demo;

import com.detectany.evaluation.AndroidQuickEvaluation;
import com.detectany.fixture.SyntheticFullProfile;
import com.detectany.http.SharkHttpService;
import com.detectany.session.MemorySession;
import java.io.IOException;
import java.util.List;

/** Opt-in HTTP test host. Only this launcher installs the synthetic full profile. */
public final class HttpHost {
    public static void main(String[] args) throws IOException {
        SharkHttpService.serve(new MemorySession.Principal("fixture", "pilot"), MemorySession.Proof.NOT_NEEDED,
            List.of(AndroidQuickEvaluation.profile(), SyntheticFullProfile.profile()));
    }
}
