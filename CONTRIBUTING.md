# Contributing to Detect-Any

Start with the [build guide](site/build.md), [collector catalog](site/detection.md) and [limitations](site/boundaries.md).

## Report a finding

Open an issue at https://github.com/lotty520/Detect-Any/issues. Include the app version, signature database version, device model, Android version, scan tier, coverage and relevant rule IDs. Describe what you expected and whether the device was modified. For a missed detection, include the component version and how you confirmed it was running.

Remove serial numbers, account details, unrelated package names and private paths. Share a minimal example. Keep raw scans, logs and screenshots containing personal data private.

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
