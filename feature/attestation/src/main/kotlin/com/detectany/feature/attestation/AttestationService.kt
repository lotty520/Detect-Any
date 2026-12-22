package com.detectany.feature.attestation

import com.detectany.core.model.CollectorId
import com.detectany.core.model.Confidence
import com.detectany.core.model.Finding

/**
 * Coordinate the request, chain verification and comparison with local observations.
 */
class AttestationService(
    private val client: AttestationSource = AttestationClient(),
    private val verifier: AttestationVerifier,
    private val crl: CrlStore,
    /** Launch API supplied by the platform adapter. */
    private val firstApiLevel: () -> Int?,
    private val ownPackageName: String? = null,
    private val ownSignerDigest: () -> ByteArray? = { null },
    private val crossInput: AttestationVerifier.CrossInput = AttestationVerifier.CrossInput(),
) {
    sealed interface Outcome {
        /** Hardware-backed result. */
        data class Trusted(
            val description: KeyDescriptionParser.KeyDescription,
            val findings: List<Finding>,
            /** Report whether revocation data was available and where it came from. */
            val revocation: CrlStore.Revocation = CrlStore.Revocation(emptySet(), CrlStore.Source.UNAVAILABLE, "not checked"),
        ) : Outcome

        /** Keep observations with insufficient trust separate from trusted results. */
        data class Degraded(
            val reason: String,
            val findings: List<Finding>,
            val revocation: CrlStore.Revocation? = null,
        ) : Outcome

        /**
         * Report contradictory attestation evidence separately from unavailable checks.
         */
        data class SpoofSuspected(
            val reason: String,
            val findings: List<Finding>,
            val revocation: CrlStore.Revocation,
            val chainRejected: Boolean = false,
        ) : Outcome
    }

    fun run(): Outcome {
        val fal = firstApiLevel()
        if (fal != null && fal < 26) {
            // Collect without trusting hardware claims from devices launched before API 26.
            val attested = client.attest()
            client.cleanup()
            return Outcome.Degraded(
                "first_api_level=$fal < 26",
                attested?.let { listOf(infoFinding("attest.degraded.first_api_level", "Attestation collected but not trusted (launch API $fal)")) } ?: emptyList(),
            )
        }

        try {
            val attested = client.attest()
                ?: return Outcome.Degraded("attestation unavailable (no keymaster or error)", emptyList())
            val signer = ownSignerDigest()
            if (ownPackageName.isNullOrBlank() || signer?.size != 32) {
                return Outcome.Degraded("application identity unavailable", emptyList())
            }
            // Preserve the source of revocation data. An unavailable list differs from an empty
            // list.
            val revocation = runCatching { crl.revocation() }.getOrElse {
                CrlStore.Revocation(emptySet(), CrlStore.Source.UNAVAILABLE, "crl error (${it.javaClass.simpleName})")
            }
            val verdict = verifier.verify(
                attested.chain, attested.challenge, ownPackageName, revocation.revokedSerials,
                AttestationVerifier.RkpPolicy(fal), expectedSignerDigest = signer,
            )
            return when (val v = verdict) {
                is AttestationVerifier.Verdict.Revoked -> Outcome.SpoofSuspected(
                    "revoked attestation certificate",
                    listOf(
                        Finding(
                            ruleId = "attest.keybox_revoked",
                            collector = CollectorId.C13_ATTESTATION, // Use the dedicated attestation collector ID.
                            confidence = Confidence.A,
                            category = Finding.Category.ATTESTATION_SPOOF,
                            framework = null,
                            detail = "A certificate in the attestation chain is on the revocation list",
                            raw = emptyMap(),
                        ),
                    ),
                    revocation,
                )

                is AttestationVerifier.Verdict.Rejected -> {
                    val level = v.softwareRootClaim
                    if (level == null) {
                        Outcome.Degraded("chain rejected: ${v.reason}", listOf(infoFinding("attest.rejected", v.reason)), revocation)
                    } else {
                        val label = if (level == KeyDescriptionParser.SecurityLevel.STRONGBOX) "StrongBox" else "TEE"
                        val detail = "The leaf claims $label, but the AOSP software attestation chain signed it. Hardware trust rejected."
                        // Keep provisional confidence until clean-device calibration. Do not count the rejection twice.
                        Outcome.SpoofSuspected(
                            detail,
                            listOf(infoFinding("attest.software_root_hardware_claim", detail)),
                            revocation,
                            chainRejected = true,
                        )
                    }
                }

                is AttestationVerifier.Verdict.SoftwareBacked -> Outcome.Degraded(
                    "software-backed attestation (forgeable)",
                    listOf(
                        Finding(
                            ruleId = "attest.software_backed",
                            collector = CollectorId.C13_ATTESTATION,
                            confidence = Confidence.B,
                            category = Finding.Category.ATTESTATION_SPOOF,
                            framework = null,
                            detail = "Attestation is software-backed (forgeable with AOSP software keybox)",
                            raw = emptyMap(),
                        ),
                    ),
                )

                is AttestationVerifier.Verdict.Trusted -> {
                    val anomalies = verifier.crossCheck(v.description, crossInput)
                    val findings = anomalies.map {
                        Finding(
                            ruleId = "attest.cross.${it.kind}",
                            collector = CollectorId.C13_ATTESTATION,
                            confidence = Confidence.A,
                            category = Finding.Category.ATTESTATION_SPOOF,
                            framework = null,
                            detail = it.detail,
                            raw = emptyMap(),
                        )
                    }
                    if (findings.isEmpty()) Outcome.Trusted(v.description, emptyList(), revocation)
                    else Outcome.SpoofSuspected("cross-check anomalies: ${anomalies.size}", findings, revocation)
                }
            }
        } catch (e: Throwable) {
            // Degrade on platform errors without interrupting the scan.
            return Outcome.Degraded("attestation parse error: " + e.javaClass.simpleName, emptyList())
        } finally {
            client.cleanup()
        }
    }

    private fun infoFinding(id: String, detail: String) = Finding(
        ruleId = id,
        collector = CollectorId.C13_ATTESTATION,
        confidence = Confidence.C,
        category = Finding.Category.ATTESTATION_SPOOF,
        framework = null,
        detail = detail,
        raw = emptyMap(),
    )
}
