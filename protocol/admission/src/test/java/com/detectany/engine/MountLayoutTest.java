package com.detectany.engine;

import com.detectany.protocol.Contract;
import com.detectany.protocol.mounttrial.*;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class MountLayoutTest {
    private final MountLayoutFacts.Profile profile = new MountLayoutFacts.Profile(
        new MountRoundFacts.Profile(null, Collections.emptyList(), Collections.emptyList()),
        "configured", "legacy", Collections.singletonList(new MountLayoutFacts.Target("one", "category")));
    private final CompilerFact candidate = CompilerFact.newBuilder().setSlot(1).setCorroborated(true).build();
    private final OverlayFact overlay = OverlayFact.newBuilder().setSource(OverlaySource.OTHER)
        .setLayers(LayerShape.TRACE).setStockShape(false).build();

    private MountLayout.Builder valid() {
        return MountLayout.newBuilder().setVersion(3).setRound(MountRound.newBuilder().setVersion(2)
            .setCaState(CaState.CA_UNCONFIGURED).setSample(MountSample.newBuilder().setVersion(1)
                .setView(MountView.VIEW_COMPLETE).setCount(200).setRegistration(Registration.ABSENT)))
            .setCaDirectory(false).setSourceCount(0).setDebugCount(0).setPair(false)
            .setLayoutPoint(false).setShapeConfirmed(false).setEtcDeclared(false).setOverlayConfirmed(false);
    }

    private void reject(MountLayout.Builder builder) {
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validateLayout(builder.build().toByteArray(), profile));
    }

    @Test public void boundedAndIsolated() {
        MountLayout.Builder b = valid().addAllOverlays(Collections.nCopies(64, overlay))
            .addAllCompilers(Collections.nCopies(16, candidate)).setDebugCount(64).setSourceCount(64);
        byte[] bytes = b.build().toByteArray();
        MountLayoutFacts facts = MountAdmission.validateLayout(bytes, profile);
        assertEquals(64, facts.overlays.size());
        assertEquals(16, facts.candidates.size());
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validateRound(bytes, profile.round));
        assertThrows(Contract.Rejection.class, () -> MountAdmission.validateLayout(new byte[1025], profile));
        reject(b.clone().addOverlays(overlay));
        reject(b.clone().addCompilers(candidate));
        reject(b.clone().setSourceCount(65));
        reject(b.clone().setDebugCount(65));
        reject(valid().addCompilers(candidate.toBuilder().setSlot(2)));
        reject(valid().setVersion(2));
        reject(valid().clearCaDirectory());
        reject(valid().addOverlays(overlay.toBuilder().clearLayers()));
        reject(valid().setRound(b.getRound().toBuilder().setVersion(1)));
        reject(valid().setPair(true));
        reject(valid().addOverlays(overlay.toBuilder().setSource(OverlaySource.LEGACY)));
    }

    @Test public void unsupportedViewDoesNotAuthorizeDerivedClaims() {
        MountRound round = valid().getRound();
        MountSample partial = round.getSample().toBuilder().clearCount().setView(MountView.VIEW_PARTIAL).build();
        MountLayout.Builder b = valid().setRound(round.toBuilder().setSample(partial));
        reject(b.clone().setOverlayConfirmed(true));
        reject(b.clone().setPair(true).setLayoutPoint(true));
        reject(b.clone().addCompilers(candidate));
        b.setRound(round.toBuilder().setSample(partial.toBuilder()
            .setView(MountView.VIEW_UNAVAILABLE).setRegistration(Registration.SKIPPED)));
        reject(b.clone().addOverlays(overlay));
        reject(b.clone().setLayoutPoint(true));
        assertTrue(MountAdmission.validateLayout(b.setShapeConfirmed(true).build().toByteArray(), profile).shapeConfirmed);
    }
}
