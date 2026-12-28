package com.detectany.engine;

import com.detectany.fixture.OnlineFullSample;
import com.detectany.protocol.platformtrial.BoundSample;
import com.detectany.protocol.platformtrial.PostureSample;
import com.detectany.protocol.v1.ExecutionStatus;
import com.detectany.protocol.v1.Progress;
import com.detectany.protocol.v1.Reason;
import java.nio.file.Path;
import java.util.*;
import static com.detectany.engine.RiskAuditTest.*;
import static com.detectany.protocol.platformtrial.Reading.*;

/** Group C. Keep the synthetic frame and coverage fixed except for the three posture flags. */
final class PostureControl {
    private static byte[] vector(int mask) {
        var posture = PostureSample.newBuilder().setVersion(1)
            .setVpn(READING_NO).setAlwaysOn(READING_UNKNOWN).setProxies(0)
            .setIncomplete(false).setSettingsUnavailable(true)
            .setInstrumentationThread((mask & 1) != 0)
            .setArgv((mask & 2) != 0)
            .setCustomClass((mask & 4) != 0)
            .setTelephony(READING_UNKNOWN).setModems(0).setLoaded(0).setAbsent(0)
            .setSimBlank(false).setNetworkBlank(false).setOperatorBlank(false).setCountriesDiffer(false)
            .setZoneDiffers(READING_UNKNOWN).setLocaleDiffers(READING_UNKNOWN)
            .setPresent(READING_UNKNOWN).setLevelPlusOne(0).setZeroVoltage(false)
            .setZeroTemperature(false).setEmptySupply(READING_UNKNOWN).build();
        var base = OnlineFullSample.frame(true, false);
        int index = 9;
        var gap = base.getBlocks(index);
        check(gap.getItemId() == 11 && !gap.hasPayload());
        var body = BoundSample.newBuilder().setScanId(base.getScanId())
            .setItemId(11).setSample(posture.toByteString()).build();
        var block = gap.toBuilder().setStatus(ExecutionStatus.OK).setReason(Reason.NONE)
            .setCoverage(gap.getCoverage().toBuilder().setProgress(Progress.FINISHED)
                .setAttempted(1).setResolved(1))
            .setPayload(body.toByteString());
        return base.toBuilder().setBlocks(index, block).build().toByteArray();
    }

    static void run(Path lib) throws Exception {
        String baseline = null, active = null;
        for (int mask : new int[]{0,1,2,3,4,5,6,7,0}) {
            var done = compare(lib, vector(mask), OnlineDecision.Policy.FULL);
            var out = done.value();
            var trace = done.snapshot();
            check(trace.state() == RiskAudit.State.VERIFIED && out.risk != null && !out.risk.conclusive);
            check(out.items.get(9).status.equals("PARTIAL") && out.items.get(9).observations.get(0).value == 1);
            var json = out.toJson();
            if (baseline == null) baseline = json;
            check(json.substring(json.indexOf("\"coverage\":{")).equals(
                baseline.substring(baseline.indexOf("\"coverage\":{"))));
            String client = out.clientSummaryJson(2);
            check(!client.contains("405") && !client.contains("instrumented") && !client.contains("rule."));
            if (mask == 0) {
                check(json.equals(baseline) && trace.rows().isEmpty() && trace.codes().isEmpty());
                check(out.risk.riskCodes.isEmpty() && out.risk.categories.isEmpty() && out.risk.score == 0);
                check(client.contains("\"categories\":[]"));
            } else {
                if (active == null) active = json;
                check(json.equals(active) && trace.rows().size() == 1 && trace.codes().equals(Set.of(405)));
                check(out.risk.riskCodes.equals(List.of(405)));
                check(out.risk.categories.equals(List.of(CollectionResultV1.RiskCategory.AUTOMATION)));
                check(client.contains("\"categories\":[\"AUTOMATION\"]"));
                var row = trace.rows().get(0);
                check(row.source() == 11 && row.grade().equals("B") && row.code() == 405);
                check(row.roles().equals(new RiskAudit.Roles(true, true, false, false, true, false)));
                check(trace.awarded().equals(Set.of("rule.automation")));
            }
        }
    }
}
