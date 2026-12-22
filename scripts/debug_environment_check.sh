#!/usr/bin/env bash
# Compare the app's own observations with a separate, read-only host snapshot.
# Requires matching debug and test APKs already installed. Never change trust or settings.
set -euo pipefail
serial=${1:?Usage: bash scripts/debug_environment_check.sh SERIAL}

host_state() {
  adb -s "$serial" shell '
    for key in development_settings_enabled adb_enabled adb_wifi_enabled; do
      value=$(settings get global "$key" 2>/dev/null)
      case "$value" in 0|1) ;; *) value=UNKNOWN ;; esac
      printf "%s=%s " "$key" "$value"
    done
  ' 2>/dev/null | tr -d '\r'
}

before=$(host_state) || { echo "Host settings unavailable. No app comparison." >&2; exit 2; }
output=$(adb -s "$serial" shell am instrument -w -r -e debugEnvironment 1 \
  -e class com.detectany.app.ReportUiSmokeTest#orchestratorFullScanRunsCleanOnEmulator \
  com.detectany.app.test/androidx.test.runner.AndroidJUnitRunner 2>/dev/null | tr -d '\r') ||
  { echo "Device test unavailable." >&2; exit 2; }
after=$(host_state) || { echo "Host snapshot lost." >&2; exit 2; }
[[ -n "$before" && "$before" == "$after" ]] ||
  { echo "Host settings changed during the test. Retry with stable settings." >&2; exit 2; }
grep -qx 'OK (1 test)' <<< "$output" || { echo "Device test failed." >&2; exit 1; }
snapshot=$(sed -n 's/^INSTRUMENTATION_STATUS: debugEnvironment=//p' <<< "$output")
[[ -n "$snapshot" && "$snapshot" != *$'\n'* ]] ||
  { echo "Missing or duplicate app snapshot." >&2; exit 1; }
printf 'Host (shell available) %s\nApp debugEnvironment %s\n' "$before" "$snapshot"
