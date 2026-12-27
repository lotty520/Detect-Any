package com.detectany.evaluation;

import com.detectany.protocol.AndroidQuickV1;
import com.detectany.protocol.v1.*;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

public class EvaluationProfileTest {
    @Test public void invalidProfilesFailBeforePublication() {
        var base = AndroidQuickEvaluation.profile();
        var item = base.items().get(0);
        assertThrows(IllegalArgumentException.class, () ->
            new EvaluationProfile.Scope(PlatformContext.getDefaultInstance(), 1));
        assertThrows(IllegalArgumentException.class, () ->
            new EvaluationProfile(base.scope(), base.plan().toBuilder().clearConfigVersion().build(),
                base.items(), base.admission()));
        for (var invalid : List.of(item.toBuilder().clearRequired(), item.toBuilder().clearWindowId(),
                item.toBuilder().setRequired(false), item.toBuilder().clearSourceRole())) {
            assertThrows(IllegalArgumentException.class, () ->
                new EvaluationProfile(base.scope(), base.plan(), List.of(invalid.build()), base.admission()));
        }
        assertEquals(AndroidQuickV1.PLATFORM, base.scope().platform());
        assertThrows(UnsupportedOperationException.class, () -> base.items().clear());
    }
}
