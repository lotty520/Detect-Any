# Plan 5002 observation contract

The Kuala Lumpur gateway accepts plan 5002. A live route does not grant permission to run a device check or distribute a candidate. Use fixed synthetic inputs for offline verification.

The private v6.12 host matches fixed visible app inputs locally. At L2 and L3 it sends the list version and app match states. After explicit per-round disclosure, it also sends the raw package and component class names of enabled accessibility services for server-side classification. It does not send accessibility events or screen contents. L1 omits both fields. The public build carries no private lists. The private service representation requires the paired gateway and must not be decoded as the older local service match vector.
The browser demo is separate. Never reuse a ticket, consent or observation from another plan.

## Visible third-party inventory since build 25

Only an explicitly approved L2 or L3 review with inventory enabled may open these readers after the ticket arrives. The ordinary SDK entry point keeps its prior behavior. Build 27 adds QUERY_ALL_PACKAGES to the demo only. The SDK uses the visibility granted to its host.

## Signed APK measurement from build 27

After consent and ticket issuance, the standalone demo sends the signing certificate in SIGNING and one CODE row named `apk-sha256` in all tiers. Its value is the lowercase 64-character SHA-256 of the signed, installed base APK. Split installs and read failures report unavailable. No APK bytes are uploaded. The gateway checks both measurements against an independently verified build. A match alone cannot authenticate a client that controls its own reports.

Hosts without `shark_measure_apk` enabled continue to use `dex-crc32`. The new key requires a paired gateway. A single reading cannot combine both formats.

## Inventory encoding

The v6 inventory overrides the historical APPLICATION and SERVICE rows in the [v4 field register](OBSERVATIONS_V4.md). Keep the v4 inner framing. Apply both the [field limits](wire/src/main/java/com/detectany/protocol/ObservationV4.java) and the stricter [inventory checks](wire/src/main/java/com/detectany/protocol/VisibleInventory.java).

| Field | Header | Field ceiling (rows / bytes per value) | Inventory entries excluding header |
| --- | --- | --- | --- |
| 10 APPLICATION | `apps3` | 513 / 255 | Up to 512 package names |
| 11 SERVICE | `services3` | 129 / 1024 | Up to 64 components, each up to 1022 bytes plus a two-byte status prefix |

The header counts as one row. A `services3` reading therefore has at most 65 rows even though the shared field permits 129. The 65,536-byte budget per list below applies to entry values.

The application and service fields use separate versioned headers, `apps3` and `services3`. The value is `3,omitted,flags`. Omitted counts unresolved owners, capped at 99,999. Flags represent truncation (1), invalid input (2), unavailable service settings (4), unavailable service manager (8) and a difference between available sources (16). A nonzero flag or omitted count requires PARTIAL. A successful empty observation has only its header. Restricted and unavailable observations carry no rows. Mixing generations within a nonempty pair is rejected.

Applications use ordered keys `v0`, `v1`, … and raw package names. Services use `s0`, `s1`, … and the canonical component prefixed by `S:` for settings only, `M:` for Android manager only or `B:` for both. Values are unique and sorted by name. Settings alone do not establish enablement. The client excludes system apps, updates to system apps and owners it cannot classify. Names cannot establish signatures, content, directory existence or absence of any package.

Each list allows up to 65,536 bytes of entry values. Applications have a 512-entry cap and a 500 ms processing budget. Services have a 64-entry cap and a 150 ms processing budget. The session deadline still applies. Names are used in memory for the approved round only and must stay out of logs, persisted records and responses.

The gateway compares each `apps3` package name with registered names and aliases using exact, case-sensitive matching. Multiple matches for one target yield a single display label at the configured B or C grade. Package matches add no points and do not verify third-party APK contents, signatures or running state. Another publisher may reuse the same name. A certificate requirement still needs separate evidence. A partial inventory can establish a match but cannot rule out an installation. The demo's own signing certificate and APK digest are checked separately.

## One round

1. Obtain fresh foreground consent for one tier and generate a random 16-byte round ID.
2. POST an empty body to `https://shark.pvxhome.com/v6/tickets`. Wait for the
   single-use ticket before opening any reader. The grant expires after 30 seconds.
3. POST one raw or negotiated frame with the bearer ticket to
   `https://shark.pvxhome.com/v6/collections`. Both requests carry `X-Plan: 5002`,
   `X-Summary-Version: 6`, `X-Purpose: integrity`, the chosen `X-Scan-Tier` and
   `X-Round` as 32 lowercase hexadecimal characters.
4. Reject redirects, retries, reused grants and mismatched versions. A 426 at ticket time
   requires an upgrade. A 204 acknowledges admission only. If delivery is uncertain, never
   resend. Stop on cancellation or expiration. Keep raw observations in memory only.

## Per-ticket upload compression

The default body is `application/vnd.detectany.observations-v6`. L1 always uses this
format. On L2 and L3 a valid ticket can carry exactly one `X-Shark-Upload` header
matching `g1(\+m1)?(\+c1-[0-9a-f]{64})?`. Ignore missing, duplicate or invalid offers.
Never reuse an offer across tickets. Both formats require a fixed content length and
no HTTP content encoding. Ticket and summary bodies are unchanged.

The negotiated media type is `application/vnd.detectany.upload-v1`. It contains a
one-byte flag mask, a four-byte big-endian original length, a 32-byte dictionary ID
when bit 0 is set, and one gzip stream. Zero flags mean plain gzip. Bit 0 allows
exact system CA references with the advertised dictionary. Bit 1 allows lossless
address deltas in mapping rows. Each replacement preserves row order, field state,
duplicates and the original byte boundaries. Restore the original frame before
validation. The original tier limits still apply at each step.

Only a completed, strictly smaller body may replace the raw frame. The shared
optimization budget is at most 100 ms within the local deadline, reserving 50 ms
for submission setup. Expiration and cancellation still take priority. No retries.

The SDK resource `detectany-upload.fp` stores the dictionary ID, count and 118
length/SHA-256 pairs in source order. The ID hashes the concatenation of each
two-byte big-endian length and its DER bytes. The index is derived from
https://curl.se/ca/cacert-2026-11-05.pem under https://www.mozilla.org/MPL/2.0/ .
It does not install a trust anchor. If the index is unavailable or its digest or
ID differs, omit certificate references. Other negotiated modes remain available.

## Wire format

All integers use big-endian byte order. Include the following components in order.

| Bytes | Meaning |
|---|---|
| 4 | Magic `44 41 4f 06` in hex |
| 2 | Unsigned plan 5002 |
| 0 or 19 | L1 omits the input states. L2 and L3 encode 19 bytes in the order below. |
| 1 | Tier 1–3 in the low two bits. Bit 2 marks a port. Bit 3 marks elapsed time. All other bits are zero. |
| 0 or 2 | At most one port in 1–65535. Only for an existing L2 or L3 host match. |
| 0 or 1 | Only L3 includes a proof phase, even when the chain is unavailable. |
| 0 or 8 | Elapsed device proof time in nanoseconds, only on L3 when bit 3 is set. |
| Remaining | Canonical [v4 field body](OBSERVATIONS_V4.md), including its header, inner plan 4003, matching tier and round. |

The entire envelope is limited to 65,536 bytes for L1, 1,048,576 for L2 and 1,114,112
for L3. A standalone inner frame cannot authorize a collection.

The state bytes follow the [Input enum](../online-sdk/src/main/java/com/detectany/sources/SourceFrame.kt)
in declaration order. They describe VPN, owner, proxy sources, telephony, slots, SIM country,
network country, operator blankness, region country, zone, locale, battery presence, level,
voltage, temperature, power supply, process, runtime and threads. Codes are 1 available,
2 restricted, 3 unavailable, 4 conditionally skipped, 5 partial and 6 unknown.
An empty value from a successful read remains distinguishable from a failed read.
A restricted reading cannot count as a negative. The default app supplies no endpoint reader.

## L3 proof and deadline

Compute the [inner challenge](OBSERVATIONS_V4.md) before proof collection, with the
attestation field unavailable and empty. Hash the ASCII prefix `DetectAny/L3/v5/`,
32-bit unsigned 5001, the 16-bit port or zero, and the inner challenge using SHA-256.
Then compute SHA-256 over `DetectAny/L3/v6/` in ASCII, the first 25 bytes of the v6
envelope including all 19 input states, and the previous digest. Bind the same sampled
inputs to the final frame. Keep the private key on the device.

Phase 1 means the chain is present, 2 absent, 3 restricted, 4 error and 5 local deadline.
Only phases 3 and 4 may omit elapsed time. The device operation has a 5,000,000,000 ns
budget including cleanup. Phase 5 requires exactly that duration and no chain. An expired
session cannot produce a client decision. A server verification delay never changes the
device phase.

## Response

Only a valid HTTP 200 JSON summary can produce a result. Limit the body to 1,024 bytes.
Bind `outputVersion` 6, `plan` 5002, `scanId`, `tier` and the six field counts to this
round. The 19 state bytes do not increase the count of planned fields. Preserve the
server's policy coverage independently. Only L3 includes a proof status. A missing chain
cannot establish verified proof. Only a `DECIDED` result contains risk. Reject malformed,
duplicate, foreign or inconsistent fields. Never compute a fallback score.
