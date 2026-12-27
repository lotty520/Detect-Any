package com.detectany.protocol;

import com.detectany.protocol.endpointtrial.*;
import com.detectany.protocol.memorytrial.MemorySample;
import com.detectany.protocol.memorytrial.Visibility;
import com.detectany.protocol.mounttrial.CaState;
import com.detectany.protocol.mounttrial.MountLayout;
import com.detectany.protocol.mounttrial.MountView;
import com.detectany.protocol.platformtrial.*;
import com.detectany.protocol.runtimetrial.*;
import com.detectany.protocol.v1.ExecutionStatus;
import com.google.protobuf.MessageLite;
import java.util.Collections;

/** Availability only, after strict v2 decoding. No policy, scores or device identifiers. */
public final class FullAvailability {
    public final int planned, resolved;
    public final ExecutionStatus status;

    private FullAvailability(int total, int known) {
        Contract.require(total > 0 && known >= 0 && known <= total, Contract.Error.MALFORMED);
        planned = total;
        resolved = known;
        status = known == 0 ? ExecutionStatus.FAILED :
            known == total ? ExecutionStatus.OK : ExecutionStatus.PARTIAL;
    }

    private static int count(boolean... checks) {
        int n = 0;
        for (boolean check : checks) if (check) n++;
        return n;
    }

    private static boolean known(Baseline value) {
        return value == Baseline.BASELINE_EQUAL || value == Baseline.BASELINE_DIFFERENT;
    }

    public static FullAvailability of(MessageLite sample) {
        if (sample instanceof FullPaths) {
            com.google.protobuf.ByteString states = ((FullPaths)sample).getStates();
            int n = 0;
            for (int i = 0; i < states.size(); i++) if ((states.byteAt(i) & 7) >= 2) n++;
            return new FullAvailability(states.size(),n);
        }
        if (sample instanceof MountLayout) {
            com.detectany.protocol.mounttrial.MountRound v = ((MountLayout)sample).getRound();
            return new FullAvailability(2,count(v.getSample().getView() == MountView.VIEW_COMPLETE,
                v.getCaState() == CaState.CA_COMPLETE));
        }
        if (sample instanceof FullProperties) {
            FullProperties v = (FullProperties)sample;
            int total = v.getPredicatesCount() + v.getPairsCount() + 1 + count(v.hasAreasAvailable());
            int missing = Collections.frequency(v.getPairsList(),0)
                + count(v.getBoot() == 0, v.hasAreasAvailable() && !v.getAreasAvailable());
            return new FullAvailability(total,total - missing);
        }
        if (sample instanceof EndpointSample) {
            EndpointSample v = (EndpointSample)sample;
            return new FullAvailability(1 + v.getFilesCount(), v.getFilesCount() -
                Collections.frequency(v.getFilesList(),FileState.INACCESSIBLE) + count(v.getTable() == UnixTable.READ));
        }
        if (sample instanceof MemorySample) {
            MemorySample v = (MemorySample)sample;
            return new FullAvailability(4,count(v.getMappings() > 0,v.getLoaders() > 0,v.getSmapsRead(),
                v.getVisibility() == Visibility.VISIBLE || v.getVisibility() == Visibility.INVISIBLE));
        }
        if (sample instanceof IntegritySample) {
            IntegritySample v = (IntegritySample)sample;
            int n = v.getEntriesCount() - Collections.frequency(v.getEntriesList(),Entry.ENTRY_UNAVAILABLE);
            return new FullAvailability(1 + v.getEntriesCount(),n + count(v.getRelocations()));
        }
        if (sample instanceof BehaviorSample) {
            BehaviorSample v = (BehaviorSample)sample;
            if (v.getFailed()) return new FullAvailability(10,0);
            int n = count(v.getChannel() == Channel.CHANNEL_COMPLETE,
                v.getReply() == Reply.REPLY_MATCH || v.getReply() == Reply.REPLY_DIFFERENT,
                v.getLegacy() == Legacy.LEGACY_DEFAULT || v.getLegacy() == Legacy.LEGACY_OTHER,
                v.getBridge() == Bridge.BRIDGE_CLEAR || v.getBridge() == Bridge.BRIDGE_STICKY);
            n += v.getLabelsCount() - Collections.frequency(v.getLabelsList(),Label.LABEL_UNAVAILABLE);
            n += v.getComparisonsCount() - Collections.frequency(v.getComparisonsList(),Comparison.COMPARISON_UNAVAILABLE);
            return new FullAvailability(10,n);
        }
        if (sample instanceof InstrumentSample) {
            InstrumentSample v = (InstrumentSample)sample;
            int n = 0;
            for (int i = 0; i < Math.min(5,v.getQualityCount()); i++)
                if (v.getQuality(i) == Quality.QUALITY_OK) n++;
            return new FullAvailability(5,n);
        }
        if (sample instanceof VirtualSample) {
            VirtualSample v = (VirtualSample)sample;
            return new FullAvailability(3,1 + count(v.getProfile() != Profile.PROFILE_UNKNOWN,v.getSensors()));
        }
        if (sample instanceof PostureSample) {
            PostureSample v = (PostureSample)sample;
            return new FullAvailability(3,count(!v.getIncomplete() && v.getVpn() != Reading.READING_UNKNOWN,
                v.getTelephony() != Reading.READING_UNKNOWN,v.getPresent() != Reading.READING_UNKNOWN));
        }
        if (sample instanceof ScreenSample) {
            ScreenSample v = (ScreenSample)sample;
            return new FullAvailability(7,count(v.getRecording() == Recording.RECORDING_VISIBLE ||
                v.getRecording() == Recording.RECORDING_NOT_VISIBLE,v.getDisplay() == Access.ACCESS_COMPLETE,
                v.getInput() == Input.INPUT_PRESENT || v.getInput() == Input.INPUT_NONE,
                v.getEndpoint() == Access.ACCESS_COMPLETE,!v.getTouchUnavailable(),!v.getDebugUnavailable(),
                v.getHistory() == History.HISTORY_ACTIVE));
        }
        if (sample instanceof GuardSample) {
            GuardSample v = (GuardSample)sample;
            return new FullAvailability(3,count(known(v.getSignature()),known(v.getDex()),v.getTraced() != Reading.READING_UNKNOWN));
        }
        throw new Contract.Rejection(Contract.Error.PLAN);
    }
}
