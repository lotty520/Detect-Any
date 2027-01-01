package com.detectany.example;

import com.detectany.online.OnlineSdk;
import com.detectany.online.ScanConsent;
import com.detectany.sdk.InstrumentTargets;

public final class JavaHost {
    /** Convert one observation already available to the host. A missing read stays unavailable. */
    public static InstrumentTargets.Endpoint existingDirect(Integer matchedPort) {
        return matchedPort == null ? InstrumentTargets.unavailable() : InstrumentTargets.direct(matchedPort);
    }

    public static ScanConsent reviewExisting(android.content.Context context, OnlineSdk.Tier tier,
            InstrumentTargets.EndpointReader reader, java.util.function.Consumer<String> present) {
        ScanConsent review = ScanConsent.candidate(tier, reader);
        present.accept(review.candidateNotice(context));
        return review;
    }

    /** Present the notice before approval. Dismissal or leaving the foreground closes this review. */
    public static ScanConsent review(android.content.Context context, OnlineSdk.Tier tier,
                                      java.util.function.Consumer<String> present) {
        ScanConsent review = ScanConsent.candidate(tier);
        present.accept(review.candidateNotice(context));
        return review;
    }

    /** On a worker after approval. Close the review when the activity stops. */
    public static OnlineSdk.Receipt submit(android.app.Activity owner, ScanConsent review) {
        return OnlineSdk.submitCandidate(owner, review);
    }
}
