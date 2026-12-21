#!/usr/bin/env bash
# FR-005: 两种核准共用。只向调用者返回通过校验的分值、定性和发现列表。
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
    # 以本轮标识隔离历史日志，无需清空设备日志。Bash 3.2 的空数组不能直接配合 set -u。
    if ! output=$(${limit[@]+"${limit[@]}"} adb -s "${serial}" shell am instrument -w \
      -e scanRun "${run}" "$@" -e class com.detectany.app.ReportUiSmokeTest#orchestratorFullScanRunsCleanOnEmulator \
      "${pkg}.test/androidx.test.runner.AndroidJUnitRunner" 2>&1); then
      echo "ENV-ERROR: instrumentation 未正常退出" >&2
      return 3
    fi
    if ! printf '%s\n' "${output}" | tr -d '\r' | grep -Eq '^OK \(1 test\)[[:space:]]*$'; then
      echo "ENV-ERROR: 本次 L2 设备测试未通过" >&2
      return 3
    fi
    logs=$(adb -s "${serial}" logcat -d -s System.out:I 2>/dev/null) || return 3
    if parsed=$(printf '%s\n' "${logs}" | tr -d '\r' | awk -v run="${run}" -v format="${format}" -f scripts/validate_scan.awk); then
      printf '%s\n' "${parsed}"
      return 0
    else
      # 只对完全无本轮日志的环境故障保留一次重试，不重试不完整报告。
      [ "$?" -eq 2 ] || return 3
    fi
  done
  return 3
}
