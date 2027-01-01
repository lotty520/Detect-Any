package com.detectany.example

import com.detectany.online.OnlineSdk
import com.detectany.online.ScanConsent
import com.detectany.sdk.InstrumentTargets

fun existingUpgraded(port: Int?): InstrumentTargets.Endpoint =
    port?.let { InstrumentTargets.upgraded(it) } ?: InstrumentTargets.unavailable()

fun reviewExisting(context: android.content.Context, tier: OnlineSdk.Tier,
                   reader: InstrumentTargets.EndpointReader, present: (String) -> Unit): ScanConsent =
    ScanConsent.candidate(tier, reader).also { present(it.candidateNotice(context)) }

fun review(context: android.content.Context, tier: OnlineSdk.Tier, present: (String) -> Unit): ScanConsent =
    ScanConsent.candidate(tier).also { present(it.candidateNotice(context)) }

/** Call on a worker after approval. Close the review when the activity stops. */
fun submit(owner: android.app.Activity, review: ScanConsent): OnlineSdk.Receipt =
    OnlineSdk.submitCandidate(owner, review)
