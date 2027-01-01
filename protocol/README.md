# Shark observation protocol

The client uses the wire schema, structural validation and bounded reader runtime. The schema retains legacy message definitions for compatibility. Policy, risk scoring, admission and result formatting run in Shark.

Build from the repository root with `./gradlew -p protocol build`. Schema checks and tests run on the host. Java Lite sources are generated under the wire build directory.

For ticket, tier and hardware proof framing, see [online SDK](../online-sdk/README.md).

The [v6 candidate](OBSERVATIONS_V6.md) has an isolated synthetic admission harness. The online gateway is limited to controlled validation.
