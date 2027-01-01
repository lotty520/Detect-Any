# Shark security policy

## Report a vulnerability privately

If a flaw in Shark could expose data or compromise the app, its updates or its build, [open a private vulnerability report](https://github.com/lotty520/shark-android/security/advisories/new). Sign in to GitHub and select **Report a vulnerability** on the repository's Security tab if the direct link is unavailable. Keep the details out of public issues, pull requests and comments.

Include the affected version or commit, Android version, expected behavior, observed impact and a minimal reproduction using synthetic data where possible. Remove secrets, account information, device identifiers and unrelated app details. Do not send signing material or full device reports.

## Which build did you test?

Check the [latest published APK](https://github.com/lotty520/shark-android/releases/latest) and identify any changes you built from source. The v0.7.0 APK is a debug-signed diagnostic build. The migration branch uses a separate online development build. Never include one-use tickets or attestation chains.

For routine detection errors or device compatibility feedback, use the [public issue forms](https://github.com/lotty520/shark-android/issues/new/choose) with a short, redacted summary. If the result could reveal a vulnerability, use the private channel above.
