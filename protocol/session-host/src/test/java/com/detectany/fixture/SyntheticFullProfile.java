package com.detectany.fixture;

import com.detectany.engine.*;
import com.detectany.evaluation.AndroidFullEvaluation;
import com.detectany.evaluation.EvaluationProfile;
import java.util.List;

/** Trusted server-side fixture. Never constructed from client inputs. */
public final class SyntheticFullProfile {
    private SyntheticFullProfile() {}

    public static final int CONFIG = 47;
    public static EvaluationProfile profile() {
        var paths = List.of(new FullFacts.Target("path.fixture", "C", "ROOT_USERSPACE", null, FullFacts.Kind.PATH));
        var mount = new MountLayoutFacts.Profile(new MountRoundFacts.Profile(null, List.of(), List.of("fixture")),
            "provider", "legacy", List.of());
        var endpoint = new EndpointFacts.Profile(
            List.of(new EndpointFacts.Target("sock.fixture", "C", "HOOK", null, false)), true);
        return AndroidFullEvaluation.profile(new FullBatch.Profile(CONFIG, paths, List.of(), mount,
            "fs.fixture", "fixture", endpoint, new AppFacts.Profile(List.of())));
    }
}
