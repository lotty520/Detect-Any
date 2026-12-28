# Privacy and network access

## Scanning on your phone

The diagnostic APK runs L1 and L2 locally. Some checks contact services on the phone through the loopback address. A build configured for signed database updates may contact GitHub at startup. L3 can contact Google for certificate revocation data. See [what each tier covers](detection.md).

## Sharing feedback

**Settings → Export report** saves a JSON report. Even a redacted export can reveal installed software through rule IDs and framework names. Review it locally. To contribute a [device report](https://github.com/lotty520/Detect-Any/issues/new?template=device-report.yml), type only a summary.

- Include the model family, Android version, app and database versions, scan tier, coverage limits and relevant findings.
- Omit serials, accounts, private paths and unrelated apps. Keep screenshots, raw logs and exports off public issues.
- Use [private vulnerability reporting](https://github.com/lotty520/Detect-Any/security/advisories/new) for flaws in Detect-Any.

## Integrating the online candidate

The [online SDK](https://github.com/lotty520/Detect-Any/blob/main/online-sdk/README.md) has a separate data flow. An integrating app provides the purpose, consent, credentials and HTTPS destination. An authorized L1 call can send observations to that server for evaluation. Review the host's policy and destination before testing.
