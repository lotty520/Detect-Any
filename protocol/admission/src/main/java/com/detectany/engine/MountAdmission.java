package com.detectany.engine;

import com.detectany.protocol.Wire;
import com.detectany.protocol.Contract;
import com.detectany.protocol.mounttrial.*;
import java.util.*;
import static com.detectany.engine.MountRoundFacts.*;
import static com.detectany.protocol.Contract.Error.BINDING;

/** Keep the draft isolated from the v1 plan and admission path. */
public final class MountAdmission {
    private MountAdmission() {}

    public static MountFacts validate(byte[] bytes) {
        return sample(Wire.mountTrial(bytes));
    }

    public static MountRoundFacts validateRound(byte[] bytes, Profile profile) {
        return round(Wire.mountRound(bytes), profile);
    }

    public static MountLayoutFacts validateLayout(byte[] bytes, MountLayoutFacts.Profile profile) {
        Contract.require(profile != null, BINDING);
        MountLayout layout = Wire.mountLayout(bytes);
        MountRoundFacts admitted = round(layout.getRound(), profile.round);
        List<MountLayoutFacts.Candidate> candidates = new ArrayList<>();
        for (CompilerFact candidate : layout.getCompilersList()) {
            Contract.require(candidate.getSlot() <= profile.targets.size(), BINDING);
            candidates.add(new MountLayoutFacts.Candidate(candidate.getSlot(), candidate.getCorroborated()));
        }
        List<MountLayoutFacts.Overlay> overlays = new ArrayList<>();
        for (OverlayFact row : layout.getOverlaysList()) {
            overlays.add(new MountLayoutFacts.Overlay(MountLayoutFacts.Source.valueOf(row.getSource().name()),
                MountLayoutFacts.Layers.valueOf(row.getLayers().name()), row.getStockShape()));
        }
        return new MountLayoutFacts(profile, admitted, overlays, candidates, layout.getSourceCount(),
            layout.getDebugCount(), layout.getCaDirectory(), layout.getPair(), layout.getLayoutPoint(),
            layout.getShapeConfirmed(), layout.getEtcDeclared(), layout.getOverlayConfirmed());
    }

    private static MountRoundFacts round(MountRound round, Profile profile) {
        Contract.require(profile != null, BINDING);
        boolean skipped = round.getSample().getRegistration() == Registration.SKIPPED;
        Contract.require(round.getDevicesCount() == (skipped ? 0 : profile.deviceTargets.size()), BINDING);
        Contract.require(profile.caProfiles.isEmpty() == (round.getCaState() == CaState.CA_UNCONFIGURED), BINDING);
        for (int slot : round.getCaSlotsList()) Contract.require(slot <= profile.caProfiles.size(), BINDING);
        List<Relation> devices = new ArrayList<>();
        for (Comparison value : round.getDevicesList()) devices.add(Relation.valueOf(value.name()));
        Map<Integer, Relation> partitions = new LinkedHashMap<>();
        for (PartitionCheck item : round.getPartitionsList()) {
            partitions.put(item.getSlot(), Relation.valueOf(item.getRelation().name()));
        }
        return new MountRoundFacts(profile, sample(round.getSample()), devices, partitions,
            Certificates.valueOf(round.getCaState().name()), round.getCaSlotsList());
    }

    private static MountFacts sample(MountSample sample) {
        MountFacts.View view;
        switch (sample.getView()) {
            case VIEW_UNAVAILABLE: view = MountFacts.View.UNAVAILABLE; break;
            case VIEW_EMPTY: view = MountFacts.View.EMPTY; break;
            case VIEW_PARTIAL: view = MountFacts.View.PARTIAL; break;
            case VIEW_COMPLETE: view = MountFacts.View.COMPLETE; break;
            case VIEW_OVER_LIMIT: view = MountFacts.View.OVER_LIMIT; break;
            default: throw new IllegalArgumentException("Unsupported mount view");
        }
        return new MountFacts(view, sample.hasCount() ? sample.getCount() : null,
            MountFacts.Registration.valueOf(sample.getRegistration().name()));
    }
}
