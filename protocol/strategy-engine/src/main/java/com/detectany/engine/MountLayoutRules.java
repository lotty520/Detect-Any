package com.detectany.engine;

import java.util.List;
import com.detectany.engine.MountStrategy.Match;
import static com.detectany.engine.MountLayoutFacts.*;

/** Host-side grading and attribution. Source slots are scoped to this admitted snapshot. */
final class MountLayoutRules {
    private MountLayoutRules() {}

    static void declarations(MountLayoutFacts facts, List<Match> out) {
        // Corroborated candidates win over other ABIs for the same module.
        boolean[] reported = new boolean[facts.profile.targets.size() + 1];
        for (int pass = 0; pass < 2; pass++) {
            for (Candidate candidate : facts.candidates) {
                if (candidate.corroborated != (pass == 0) || reported[candidate.slot]) continue;
                if (candidate.slot == 0) {
                    if (!candidate.corroborated) continue;
                    out.add(new Match("mount.art_data_override", "C", "ROOT_USERSPACE", null, true, 0));
                } else {
                    Target target = facts.profile.targets.get(candidate.slot - 1);
                    out.add(new Match("mount.art_compiler." + target.framework, "C", target.category,
                        target.framework, candidate.corroborated, 0));
                }
                reported[candidate.slot] = true;
            }
        }
        if (facts.caDirectory) out.add(new Match("mount.system_ca_tmpfs", "C", "NETWORK_MITM", null));

        for (int i = 0; i < facts.overlays.size(); i++) {
            Overlay row = facts.overlays.get(i);
            boolean registered = row.source == Source.REGISTERED;
            if (row.stockShape && !registered && row.layers == Layers.NONE) continue;
            boolean backing = row.layers == Layers.BACKING || row.layers == Layers.WRITABLE;
            String provider = registered ? facts.profile.provider :
                row.source == Source.LEGACY ? facts.profile.legacy : null;
            out.add(new Match("mount.overlay", backing ? "B" : "C", "ROOT_USERSPACE", provider,
                registered || row.layers == Layers.WRITABLE, i + 1));
        }
        for (int i = 0; i < facts.sourceCount; i++)
            out.add(new Match("mount.source_magisk", "C", "ROOT_USERSPACE", facts.profile.legacy));
        for (int i = 0; i < facts.debugCount; i++)
            out.add(new Match("mount.debug_ramdisk", "C", "ROOT_USERSPACE", facts.profile.legacy));
    }

    static void views(MountLayoutFacts facts, List<Match> out) {
        MountFacts sample = facts.round.sample;
        boolean complete = sample.view == MountFacts.View.COMPLETE || sample.view == MountFacts.View.OVER_LIMIT;
        if (facts.pair) {
            out.add(new Match("mount.native_pair", "C", "ROOT_USERSPACE", facts.profile.provider, true, 0));
        } else if (facts.shapeConfirmed && !facts.layoutPoint &&
                (complete || sample.registration == MountFacts.Registration.SKIPPED)) {
            out.add(new Match("mount.devpts_shape", "C", "ROOT_USERSPACE", null, true, 0));
        }
        if (facts.overlayConfirmed && !facts.etcDeclared) {
            out.add(new Match("mount.overlay_view", "C", "ROOT_USERSPACE", facts.profile.provider, true, 0));
        }
    }
}
