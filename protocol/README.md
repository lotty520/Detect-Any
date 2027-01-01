# Shark observation protocol

The client uses the wire schema, structural validation and bounded reader runtime. The schema retains legacy message definitions for compatibility. Policy, risk scoring, admission and result formatting run in Shark.

Build from the repository root with `./gradlew -p protocol build`. Schema checks and tests run on the host. Java Lite sources are generated under the wire build directory.

For ticket, tier and hardware proof framing, see [online SDK](../online-sdk/README.md).

Start with the [v6 protocol](OBSERVATIONS_V6.md) for current inventory limits, consent, transport and response semantics. The [archived v4 contract](OBSERVATIONS_V4.md) describes the shared inner framing. Run the [example host tests](../online-sdk/README.md#evaluate-the-sdk-locally) with synthetic data to exercise the SDK without sending device observations.
