#!/usr/bin/env bash
# TP 核准。0 通过，1 门槛失败，2 无配置，3 环境、报告或配置错误。
set -uo pipefail
START_DIR=$PWD
cd "$(dirname "$0")/.." || exit 3
if ! command -v python3 >/dev/null || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
  echo "ENV-ERROR: TP 核准需要 Python 3.9+" >&2
  exit 3
fi
if [ "$#" -eq 2 ] && [ "$1" = --check ]; then
  cd "${START_DIR}" || exit 3
  exec python3 -B "$(dirname "$0")/tp_certify.py" check "$2"
fi
case "$#:${2:-}" in
  1:|2:--new|3:--record|3:--record-diagnostics) ;;
  *) echo '用法: tp_certify.sh <serial> [--new | --record FILE | --record-diagnostics FILE] 或 --check FILE' >&2; exit 3 ;;
esac
SERIAL=$1
PKG=com.detectany.app
APK=app/build/outputs/apk/debug/app-debug.apk
TESTAPK=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
MODEL=$(adb -s "${SERIAL}" shell getprop ro.product.model 2>/dev/null | tr -d '\r')
[ -n "${MODEL}" ] || { echo "ENV-ERROR: 设备不可达" >&2; exit 3; }
FORMAT=tp
if [ "${2:-}" = --record-diagnostics ]; then FORMAT=tpdiag; fi
if [ "$#" -eq 3 ]; then
  DEST=$3
  case "${DEST}" in /*) ;; *) DEST="${START_DIR}/${DEST}" ;; esac
  [ ! -e "${DEST}" ] || { echo "ENV-ERROR: 记录已存在" >&2; exit 3; }
  API=$(adb -s "${SERIAL}" shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r')
  ABI=$(adb -s "${SERIAL}" shell getprop ro.product.cpu.abi 2>/dev/null | tr -d '\r')
  set -- "${DEST}" "${API}" "${ABI}" "${APK}" "${TESTAPK}"
else
  set --
fi
adb -s "${SERIAL}" install -r -t "${APK}" >/dev/null 2>&1 || { echo "ENV-ERROR: 主包安装失败" >&2; exit 3; }
adb -s "${SERIAL}" install -r -t "${TESTAPK}" >/dev/null 2>&1 || { echo "ENV-ERROR: 测试包安装失败" >&2; exit 3; }

source scripts/certify_scan.sh || exit 3
REPORT=$(certify_l2_scan "${SERIAL}" "${PKG}" "${FORMAT}") || REPORT=INVALID
exec python3 -B scripts/tp_certify.py "${FORMAT}" "${SERIAL}" "${MODEL}" "$@" <<< "${REPORT}"
