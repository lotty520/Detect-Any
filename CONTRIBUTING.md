# Contributing to Shark

Start with the [build guide](site/build.md) and [privacy boundary](site/privacy.md). The client contains observation readers, data minimization, transport and display. Keep decision rules, weights, backend sources, credentials, device captures and private data out of the client.

Use synthetic fixtures to test both accepted and rejected requests. Cover cancellation, unknown delivery, no decision and a valid zero separately. Do not silently upload observations during builds, test runs or startup.

Choose a [device report, false positive, missed detection or feature request](https://github.com/lotty520/shark-android/issues/new/choose). For a device report, include the build, model family, Android version, selected level, reported coverage and expected behavior. Do not attach certificates, identifiers, app lists, private paths, tokens or raw reports. [Report vulnerabilities privately](SECURITY.md).
