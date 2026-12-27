package com.detectany.engine;

import com.detectany.protocol.Wire;
import com.detectany.protocol.memorytrial.MemorySample;
import java.util.ArrayList;
import java.util.List;
import static com.detectany.engine.MemoryFacts.*;
import static com.detectany.protocol.Contract.require;
import static com.detectany.protocol.Contract.Error.MALFORMED;

public final class MemoryAdmission {
    private MemoryAdmission() {}

    public static MemoryFacts validate(byte[] bytes) {
        MemorySample sample = Wire.memoryTrial(bytes);
        Visibility visibility = Visibility.valueOf(sample.getVisibility().name());
        int mappings = sample.getMappings(), namedOrNonExec = mappings - sample.getExecAnon();
        int loaders = sample.getLoaders(), target = sample.getTarget();
        require((visibility == Visibility.FAILED) == (mappings == 0), MALFORMED);
        require(mappings > 0 || (loaders == 0 && sample.getDescriptors() == 0 && !sample.getSmapsRead()), MALFORMED);
        require(sample.getLabelsCount() <= namedOrNonExec && sample.getDirty() <= namedOrNonExec, MALFORMED);
        require(sample.getSmapsRead() || sample.getDirty() == 0, MALFORMED);
        require(sample.getSourcesCount() <= loaders && sample.getUncovered() <= loaders, MALFORMED);
        require(!sample.getReviewed() || (loaders > 0 && visibility != Visibility.UNAVAILABLE), MALFORMED);
        require(sample.getReviewed() || (target == 0 && sample.getSourcesCount() == 0), MALFORMED);

        List<Label> labels = new ArrayList<>();
        for (com.detectany.protocol.memorytrial.Label row : sample.getLabelsList()) {
            require(row.getBacking() != 0 || row.getFragment() != 0, MALFORMED);
            require(row.getBacking() == 0 || sample.getSmapsRead(), MALFORMED);
            labels.add(new Label(row.getBacking(), row.getFragment()));
        }
        List<Source> sources = new ArrayList<>();
        for (com.detectany.protocol.memorytrial.Source row : sample.getSourcesList()) {
            require(row.getRoot() <= loaders + target, MALFORMED);
            sources.add(new Source(Role.valueOf(row.getRole().name()), row.getRoot()));
        }
        return new MemoryFacts(visibility, mappings, sample.getExecAnon(), sample.getSmapsRead(), loaders,
            sample.getDirty(), sample.getDescriptors(), sample.getUncovered(), labels,
            sample.getReviewed(), target, sources);
    }
}
