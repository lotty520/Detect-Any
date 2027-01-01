# Archived v4 observation contract

The current SDK uses the [v6 envelope](OBSERVATIONS_V6.md). It reuses the inner header, field IDs and row framing below. The v4 HTTP route is retired. For the public app's visible inventory, use the [v6 inventory encoding and limits](OBSERVATIONS_V6.md#inventory-encoding). The local match rules and limits for fields 10 and 11 below describe the historical format only.

Version 4, plan 4003, purpose integrity. Isolated synthetic tests only. The production gateway does not register this plan. Never use a v2 or v3 credential, prior consent or a fallback transport. A 204 in the isolated harness means admission only. No v4 decision or hardware trust is implied.

POST /v4/tickets with an empty body, then POST /v4/collections with a 30-second single-use Bearer ticket and application/vnd.detectany.observations-v4. Both requests carry X-Plan 4003, X-Scan-Tier L1/L2/L3, X-Summary-Version 4, X-Purpose integrity and X-Round (fresh 16 bytes in lowercase hex). The grant is bound to the same tier and round. Limit to one submission. Reject redirects, compressed input, mixed versions and replays. Real transport requires the fixed HTTPS origin, fresh informed consent and platform access. No raw logging or persistence.

All integers are unsigned, big endian. Header = 44 41 4f 04 in hex, u16 plan, u8 level (1/2/3), 16 round bytes. In ID order include each applicable field once. Block = u8 ID, u8 state, u16 row count. States 1 complete, 2 partial with at least one row, 3 restricted, 4 unavailable, 5 unconfigured. States 3–5 carry zero rows. A missing permission is restricted. Report an unavailable source separately from an observed empty set. At least one row per frame. Never infer a negative from a gap.

Each row carries a unique field-local UTF-8 key (u16 byte length, 1–2048 bytes) and a reading (u16 byte length and bytes). Text is strict UTF-8 without NUL. Only a property may have an empty value. Certificate rows are single DER X.509 objects, structural parsing conveys no trust. Keys can be round-local ordinals for repeated observations. No client verdicts, private keys, control commands or private policy tables. The frame cap takes precedence over the individual maxima. Candidate limits L1 65536, L2 1048576, L3 1114112 bytes. These are engineering budgets for synthetic validation. Real distributions and performance remain unverified.

## Decision response

Only a policy-backed candidate endpoint can return HTTP 200. Use compact application/json,
one Content-Length and at most 1024 bytes. No compression, transfer encoding or redirects.
Require outputVersion 4, plan 4003, scanId equal to the round, tier, decision, policyCoverage
and coverage. Count each transmitted field once in planned and one of complete, partial,
restricted, unavailable or unconfigured. The SDK recomputes all six counts. Policy coverage
is independent and never complete when observations or verification are incomplete.
Only L3 has proof. Only DECIDED has risk with score, conclusive, sorted unique categories
and optional rating. NO_DECISION has no risk. Unknown fields, duplicate keys, a wrong round,
plan, tier or protocol version never produce a result. A 204 has no decision. No retry.

## Local package matching

Plan 4003 supersedes synthetic plans 4001 and 4002. Only L2/L3 use these fields. A private Debug
host supplies ordered inputs in a JNI library. Load it at most once, after consent and ticket
admission. The default host leaves this disabled. A missing library in an enabled build
means unavailable. Never assume the native data is secret. No remote targeting or additional package
visibility permission. Both fields start with version (positive decimal, up to nine digits)
when configured. The server must know that exact list revision. Empty configuration skips
all lookups. Never send package or component text, certificate bytes or content in these fields.

An explicitly configured private Debug host can append exactly one p0 row to APPLICATION
after all package results. It checks metadata for a fixed application directory without
following links or reading contents. D means visible directory, N not found, R restricted
and U unavailable. R and U imply partial coverage. Only D supplies display evidence.
The path never appears in a frame. The server rejects an unexpected or missing p0.

APPLICATION uses a0 through a63 in list order. N means not observed, V visible, U pin unavailable,
D different pin, E equal pin, C content confirmed, X content unconfirmed. SERVICE uses r0 through
r63 for remote app visibility (N not observed, I installed, E enabled, U service unknown) followed
by s0 through s63 for enabled services. Each service value is a comma-separated match bit and the
one-based first positions for the same package and domain within this round. A single denied package lookup leaves other fixed targets eligible.
An unavailable service setting can still yield U for visible remote apps. It cannot
supply enabled-service evidence. These results can reveal app usage. They are not scores. Other observations, including the L3 chain, can contain names.

## Path and property readings

The public path manifest contains only absolute paths and the first applicable tier. Read the four
quick paths or all 33 full paths directly, even if a parent directory cannot be listed. Keys are
the paths. Values are canonical decimal state codes. The low three bits encode failed, denied,
absent, directory, executable regular file or other present file (0–5). Bits 3 and 4 carry
independent native and Java differences only for resolved states. Missing rows are unresolved.
No remote party supplies names, selection criteria or executable instructions.

L1 reads exactly the 17 published property names in order, retries missing members of the six
platform pairs locally and rechecks boot state last. L2 and L3 use the system snapshot with
independent reads for missing pair members and boot state. Keys start with `p:` for the initial
value and `d:` for independent reads. Empty and missing values are distinct. The property directory
is independent. Its rows use the filename as key and decimal flags (bit 0 unreadable, bit 1 empty).
Enumeration failure reports an unavailable directory without manufacturing rows.

The guard uses the current public signing certificate (`signer`), an unsigned decimal aggregate
DEX checksum (`dex-crc32`) and the observed decimal tracer field (`tracer`). An unreadable trace
is unavailable, not zero. The reference digest and expected checksum stay on the server. Missing
references are unconfigured and never learned from a client.

L2 and L3 include the platform model in DEVICE (`model`). MOUNT carries ordered
`info:N` and `fs:N` lines, newline-packed `stats:N` device records and observed decimal
`dev:`, `type:`, `mount:` and `node:` metadata keyed by fixed local paths. A character
node adds its device number after a comma. The optional `stable` bit records byte-for-byte
line equality on reread. Missing metadata is unknown. A partial view cannot establish
a complete count or corroborate a hidden mount. CERTIFICATE contains only DER-encoded
system entries in ordinal `system:N` slots. User entries and alias names are excluded.
An empty or unreadable system store cannot establish complete coverage.

ENDPOINT has the Android API level, independent file states for two fixed PATH entries,
and newline-packed local socket names from API 24–28 only. This source opens no socket.
API 29+ skips the table. A missing table header, a read failure or an over-budget table retains the file
results and marks the field partial.
RUNTIME records the app library's entry comparisons and bounded import reference states.
It never includes code bytes or addresses. BEHAVIOR carries the process ABI, fixed
operation results, new descriptor rows, label control and permitted measurements, bridge
status and three comparison states. There are no server-selected operations. The original
native guard, control gate and 32-descriptor / 64-import limits remain in effect.
Server analysis separates restricted, unavailable and noncomparable results from negatives.

MAPPING includes only the current process. Loader rows precede the regions snapshot.
Series are split across numbered rows on Unicode scalar boundaries, then reassembled
before decoding decimal UTF-16 length, a colon and the exact text of each record. Path
slots reference a round-local ordered dictionary. Numbered process snapshots preserve
the first usable read and both thread observations. The optional host endpoint retains
its 300 ms budget. The App has no endpoint reader and reports `unconfigured`. Synthetic
hosts can supply the existing quality and transport pair. No remote target is accepted.
The production plan still forbids completed endpoint observations.

ENVIRONMENT includes the original seven fixed paths and three fixed property names.
File states distinguish present, absent, restricted and unknown. A value prefix preserves
empty property values. Build and sensor text, renderer, current user flags, process owner,
CPU and group readings have no local tool matching or grading. An unavailable sensor service or denied sensor read does not establish absent
sensors. Incomplete presence readings cannot carry timing samples.

POSTURE carries network source names, VPN state and an owner relation, never proxy endpoints
or the VPN owner name. SIM slot states, country codes, operator blank state, time zone region,
locale country, battery presence, level, voltage, temperature and supply visibility are optional.
It also carries the first six characters of this process name and the instrumentation class.
The server uses thread names from the same MAPPING field and joins service matches once.
Unknown keys are rejected. Missing sources cannot establish complete coverage.

DISPLAY and INPUT are scoped to the approved foreground Activity for L2 or L3. The
App alone declares the optional Android recording-status permission. An absent grant,
unsupported OS, unavailable result and visible or non-visible status are distinct.
Panel and device names, routing state, display change counts and at most 200 touch
observations (flags, virtual source, device number and mouse-down indicator) are
eligible. No key, text, coordinate, image or audio content is observed. An approved window waits for focus before subscribing. Pausing or losing
focus clears the window. Cancellation, expiry and the final snapshot release callbacks. An empty
sample is never a completed touch check.

Only L3 may include CLAIM and ATTESTATION. CLAIM uses the ordered decimal fields `lock`
(unknown, unlocked, locked = 0, 1, 2), `patch` (YYYYMM or 0) and `launch` (unknown,
through API 25, API 26–35 or API 36+ = 0–3). The hardware challenge is SHA-256 over
ASCII `DetectAny/L3/v4/`, the 43 ASCII ticket characters and the canonical L3 frame
with ATTESTATION set to unavailable and empty. This binds all base fields, claims and
the round before key creation. Return only this round's leaf-first DER rows `chain:N`.
Skip chain creation when declarations are unavailable. Without a chain the only valid proof status is UNAVAILABLE. Missing proof preserves base evidence and cannot establish trust. v3 verification is separate.

## Field register

First tier includes all higher tiers. All fields require explicit per-round consent. Access describes the source boundary, never an instruction to obtain additional Android permissions. Higher-level semantics and server evaluation require per-source parity tests before activation.

| ID | Field | First | Rows | Bytes per value | Source / access | Integrity use |
|---|---|---|---|---|---|---|
| 1 | PATH | L1 | 512 | 2048 | Visible filesystem | Path and read states |
| 2 | PROPERTY | L1 | 4096 | 4096 | Readable system properties | Attribute comparison |
| 3 | SIGNING | L1 | 16 | 8192 | Own package, public DER | App signing baseline |
| 4 | CODE | L1 | 128 | 256 | Own app and process | Code integrity |
| 5 | TRACE | L1 | 1 | 32 | Own process | Tracker state |
| 6 | PROPERTY_AREA | L2 | 256 | 1024 | Readable property directory | Directory coverage |
| 7 | MOUNT | L2 | 1024 | 4096 | Visible mount table | Layout consistency |
| 8 | CERTIFICATE | L2 | 256 | 8192 | Readable public DER | System or app provenance |
| 9 | ENDPOINT | L2 | 256 | 1024 | Platform-visible socket facts | Endpoint consistency |
| 10 | APPLICATION | L2 | 66 | 9 | Legacy local matches, see [v6 apps3](OBSERVATIONS_V6.md#inventory-encoding) | Installation evidence, display only |
| 11 | SERVICE | L2 | 129 | 9 | Legacy local matches, see [v6 services3](OBSERVATIONS_V6.md#inventory-encoding) | Installed vs enabled |
| 12 | MAPPING | L2 | 4096 | 2048 | Own process mappings | Mapping consistency |
| 13 | DEVICE | L2 | 64 | 1024 | Platform-permitted model and identifiers | Device baseline |
| 14 | BEHAVIOR | L2 | 128 | 256 | Existing guarded platform calls | Measurement consistency |
| 15 | RUNTIME | L2 | 256 | 1024 | Own runtime | Runtime observations |
| 16 | ENVIRONMENT | L2 | 128 | 512 | Accessible hardware APIs | Platform consistency |
| 17 | POSTURE | L2 | 128 | 512 | Permitted settings and network state | System configuration |
| 18 | DISPLAY | L2 | 128 | 512 | Permitted display callbacks | Display changes |
| 19 | INPUT | L2 | 512 | 128 | Own foreground window, consent period | Input event observations |
| 20 | CLAIM | L3 | 3 | 32 | System declarations | Boot, patch and launch comparison |
| 21 | ATTESTATION | L3 | 8 | 8192 | Current Android Keystore public DER | Challenge-bound proof only |

Rollback disables the candidate routes. No downgrade, reuse of old identifiers, or resubmission. Production v2 and v3 frame limits and permissions stay unchanged.
