#!/usr/bin/env bash
# FR-005: Share one validated scan result across both certification commands.
certify_l2_scan() {
  local serial=$1 pkg=$2 format=${3:-plain} attempt run output logs parsed
  local -a limit
  set --
  if [ "${format}" = tpdiag ]; then
    set -- -e apatchDiagnostic 1
  fi
  limit=()
  if command -v timeout >/dev/null; then
    limit=(timeout 300)
  elif command -v gtimeout >/dev/null; then
    limit=(gtimeout 300)
  fi
  for attempt in 1 2; do
    run="scan_$$_${RANDOM}_${RANDOM}_${attempt}"
    adb -s "${serial}" shell am force-stop "${pkg}" >/dev/null 2>&1 || return 3
    # Correlate logs by run ID. Bash 3.2 requires care with unset arrays under nounset.
    if ! output=$(${limit[@]+"${limit[@]}"} adb -s "${serial}" shell am instrument -w \
      -e scanRun "${run}" "$@" -e class com.detectany.app.ReportUiSmokeTest#orchestratorFullScanRunsCleanOnEmulator \
      "${pkg}.test/androidx.test.runner.AndroidJUnitRunner" 2>&1); then
      echo "ENV-ERROR: Instrumentation exited abnormally" >&2
      return 3
    fi
    if ! printf '%s\n' "${output}" | tr -d '\r' | grep -Eq '^OK \(1 test\)[[:space:]]*$'; then
      echo "ENV-ERROR: L2 device test failed" >&2
      return 3
    fi
    logs=$(adb -s "${serial}" logcat -d -s System.out:I 2>/dev/null) || return 3
    if parsed=$(printf '%s\n' "${logs}" | tr -d '\r' | awk -v run="${run}" -v format="${format}" -f scripts/validate_scan.awk); then
      printf '%s\n' "${parsed}"
      return 0
    else
      # Retry once only if the entire current report is absent.
      [ "$?" -eq 2 ] || return 3
    fi
  done
  return 3
}
