#!/usr/bin/env bash
# TP certification exits with 0 for success, 1 for failed checks, 2 for no profile and 3 for invalid
# input or environment.
set -uo pipefail
START_DIR=$PWD
cd "$(dirname "$0")/.." || exit 3
if ! command -v python3 >/dev/null || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
  echo "ENV-ERROR: TP certification requires Python 3.9+" >&2
  exit 3
fi
if [ "$#" -eq 2 ] && [ "$1" = --check ]; then
  cd "${START_DIR}" || exit 3
  exec python3 -B "$(dirname "$0")/tp_certify.py" check "$2"
fi
case "$#:${2:-}" in
  1:|2:--new|3:--record|3:--record-diagnostics) ;;
  *) echo 'Usage: tp_certify.sh <serial> [--new | --record FILE | --record-diagnostics FILE] or --check FILE' >&2; exit 3 ;;
esac
SERIAL=$1
PKG=com.detectany.app
APK=app/build/outputs/apk/debug/app-debug.apk
TESTAPK=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
MODEL=$(adb -s "${SERIAL}" shell getprop ro.product.model 2>/dev/null | tr -d '\r')
[ -n "${MODEL}" ] || { echo "ENV-ERROR: Device unreachable" >&2; exit 3; }
FORMAT=tp
if [ "${2:-}" = --record-diagnostics ]; then FORMAT=tpdiag; fi
if [ "$#" -eq 3 ]; then
  DEST=$3
  case "${DEST}" in /*) ;; *) DEST="${START_DIR}/${DEST}" ;; esac
  [ ! -e "${DEST}" ] || { echo "ENV-ERROR: Record already exists" >&2; exit 3; }
  API=$(adb -s "${SERIAL}" shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r')
  ABI=$(adb -s "${SERIAL}" shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r')
  set -- "${DEST}" "${API}" "${ABI}" "${APK}" "${TESTAPK}"
else
  set --
fi
adb -s "${SERIAL}" install -r -t "${APK}" >/dev/null 2>&1 || { echo "ENV-ERROR: App installation failed" >&2; exit 3; }
adb -s "${SERIAL}" install -r -t "${TESTAPK}" >/dev/null 2>&1 || { echo "ENV-ERROR: Test APK installation failed" >&2; exit 3; }

source scripts/certify_scan.sh || exit 3
REPORT=$(certify_l2_scan "${SERIAL}" "${PKG}" "${FORMAT}") || REPORT=INVALID
exec python3 -B scripts/tp_certify.py "${FORMAT}" "${SERIAL}" "${MODEL}" "$@" <<< "${REPORT}"
