# Contributing to Detect-Any

Start with the [build guide](site/build.md), [collector catalog](site/detection.md) and [limitations](site/boundaries.md).

## Report a finding

Choose a [feedback form](https://github.com/lotty520/Detect-Any/issues/new/choose). For a first contribution, run **L2 Full** on a physical device you own or have permission to test. Open **Capabilities** before checking **Threats**. A stock phone with no findings is useful too.

| What happened | Where to share it |
| --- | --- |
| You tried the app, including a scan with limited coverage | [Device report](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml) |
| A legitimate setup was flagged | [False positive](https://github.com/lotty520/Detect-Any/issues/new?template=false-positive.yml) |
| A condition you verified was active went undetected | [Missed detection](https://github.com/lotty520/Detect-Any/issues/new?template=missed-detection.yml) |
| You want a different result or workflow | [Feature request](https://github.com/lotty520/Detect-Any/issues/new?template=feature-request.yml) |

Search existing reports first. When the device, app version and symptoms match, add the differences in a comment. Include the model family, Android version, app and database versions, scan tier, coverage limits and relevant rule IDs. An unavailable check leaves the condition unknown.

Public reports need only a short summary. Omit serials, accounts, unrelated packages and private paths. Keep raw logs, screenshots and exported reports private. [Report security vulnerabilities privately](SECURITY.md).

## First pull request

Try reproducing an open report, correcting a confusing guide or adding a regression test with synthetic input. For a detector change, describe the legitimate case you tested alongside the positive example.

## Change a detector

1. Identify the observable condition and a legitimate case that could look similar. Add a regression test for both. Document the evidence behind the proposed grade.
2. Use `data/signature` for known framework signatures. Bump the bundled database version when changing entries and specify version bounds where applicable. Keep private signing keys outside the repository.
3. Implement new observation mechanisms through `Collector` in `core/model`. The engine schedules collectors in parallel. Bound reads and waits, report unavailable inputs and keep exceptions inside the collector.
4. Check platform support through `compat/platform`. Keep Android API 24 compatibility in JVM code. Use the existing native syscall guard and preserve 16 KB alignment for both ARM architectures.
5. Run the [verification procedure](site/accuracy.md) before committing probe, signature or grading changes. A mock response only verifies the parser. Record what you actually tested and identify missing coverage.

## Prepare a pull request

- [ ] Run the relevant [build and test commands](site/build.md) and report the results.
- [ ] Include a redacted before/after comparison for each affected device class. Investigate every unexpected finding.
- [ ] Update the relevant guides in `site/` when behavior changes. Keep the [Chinese README](README.zh-CN.md) and [Chinese detection guide](site/detection.zh-CN.md) in sync with their English editions.
- [ ] Keep device profiles, baselines, measurement files and engineering notes local. Use synthetic data in test fixtures.
- [ ] Use English for tracked file names, source comments, messages, scripts and documentation outside the localized pages. Use Unicode escapes when a test requires a specific non-English input.
- [ ] Run `python3 -B scripts/check_public_docs.py` after staging changes. It checks the Git index for local-only paths, missing local documentation links and unexpected Han characters. Only the two Chinese pages, their language links on the English pages and translation values in `app/src/main/res/values-b+zh+Hans/strings.xml` may contain Han characters.
- [ ] Run `mkdocs build --strict` to verify the site.
