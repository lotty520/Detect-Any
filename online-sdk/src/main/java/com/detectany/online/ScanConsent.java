package com.detectany.online;

import android.content.Context;
import com.detectany.sdk.InstrumentTargets.EndpointReader;
import java.security.SecureRandom;
import java.util.Objects;

/** One foreground review. Create a fresh instance even after declining or cancelling. */
public final class ScanConsent implements AutoCloseable {
    public final OnlineSdk.Tier tier;
    public final int plan;
    private final byte[] round = new byte[16];
    private enum Phase { REVIEW, APPROVED, RUNNING, CLOSED }
    private Phase phase = Phase.REVIEW;
    private Runnable revoke;
    private EndpointReader endpoint;
    private final boolean endpointConfigured;
    private final boolean visibleInventory;

    private ScanConsent(OnlineSdk.Tier tier, EndpointReader endpoint, boolean visibleInventory) {
        this.visibleInventory = visibleInventory;
        this.tier = Objects.requireNonNull(tier);
        this.plan = com.detectany.sources.SourceFrame.PLAN;
        this.endpoint = endpoint;
        this.endpointConfigured = endpoint != null;
        new SecureRandom().nextBytes(round);
    }

    public static ScanConsent candidate(OnlineSdk.Tier tier) {
        return new ScanConsent(tier, null, false);
    }

    /** L2/L3 only. Show the raw package and accessibility disclosure before approving this round. */
    public static ScanConsent candidateWithInventory(OnlineSdk.Tier tier) {
        if (tier == OnlineSdk.Tier.L1) throw new IllegalArgumentException("Inventory outside plan");
        return new ScanConsent(tier, null, true);
    }

    synchronized boolean inventoryActive() {
        return visibleInventory && phase == Phase.RUNNING;
    }

    /** Bind a single existing observation before showing this L2/L3 notice. Never probe from the callback. */
    public static ScanConsent candidate(OnlineSdk.Tier tier, EndpointReader endpoint) {
        if (tier == OnlineSdk.Tier.L1) throw new IllegalArgumentException("Endpoint outside plan");
        return new ScanConsent(tier, Objects.requireNonNull(endpoint), false);
    }

    /** Called once by the session after receiving its ticket. */
    synchronized EndpointReader takeEndpoint() {
        if (phase != Phase.RUNNING) return null;
        EndpointReader current = endpoint;
        endpoint = null;
        return current;
    }

    public boolean isCandidate() { return plan == com.detectany.sources.SourceFrame.PLAN; }

    public String candidateNotice(Context context) {
        if (!isCandidate()) throw new IllegalStateException("Wrong plan");
        StringBuilder text = new StringBuilder(context.getString(R.string.shark_review, tier.name()))
            .append("\n\n").append(context.getString(R.string.shark_basic));
        if (visibleInventory) text.append("\n\n").append(context.getString(R.string.shark_inventory));
        else if (tier != OnlineSdk.Tier.L1) text.append("\n\n").append(context.getString(R.string.shark_local_matches));
        if (tier != OnlineSdk.Tier.L1) text.append("\n\n").append(context.getString(R.string.shark_extended));
        if (endpointConfigured) text.append("\n\n").append(context.getString(R.string.shark_endpoint));
        if (tier == OnlineSdk.Tier.L3) text.append("\n\n").append(context.getString(R.string.shark_proof));
        return text.append("\n\n").append(context.getString(R.string.shark_retention)).toString();
    }

    /** Call only on affirmative user action for this exact review. */
    public synchronized boolean approve() {
        if (phase != Phase.REVIEW) return false;
        phase = Phase.APPROVED;
        return true;
    }

    synchronized boolean beginCandidate(OnlineSdk.Tier requested, Runnable cancel) {
        return isCandidate() && start(requested, Objects.requireNonNull(cancel));
    }

    private boolean start(OnlineSdk.Tier requested, Runnable cancel) {
        if (tier != requested || phase != Phase.APPROVED) return false;
        phase = Phase.RUNNING;
        revoke = cancel;
        return true;
    }

    byte[] round() { return round.clone(); }

    public synchronized boolean active(String purpose, OnlineSdk.Tier requested) {
        return "integrity".equals(purpose) && requested == tier && phase == Phase.RUNNING;
    }

    @Override public void close() {
        Runnable cancel;
        synchronized (this) {
            phase = Phase.CLOSED;
            endpoint = null;
            cancel = revoke;
            revoke = null;
        }
        if (cancel != null) cancel.run();
    }
}
