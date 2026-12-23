#!/usr/bin/env bash
# Check emulator indicators and test runner observations against a normal app launch.
# Usage: scripts/verify_v16_google_test_stack.sh <serial> [--realdevice]
# Use --realdevice for physical device false positive checks.
set -u

PKG=com.detectany.app
SERIAL="${1:?Usage: $0 <adb-serial> [--realdevice]}"
MODE="${2:-}"
A="adb -s $SERIAL"
APK=app/build/outputs/apk/debug/app-debug.apk
TESTAPK=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk

echo "== 0. Prerequisites =="
$A wait-for-device
until [ "$($A shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do sleep 2; done
echo "booted."

echo "== 1. C10 guest observations =="
$A shell getprop ro.kernel.qemu
$A shell getprop ro.boot.qemu.avd_name
$A shell getprop ro.kernel.qemu.avd_name
$A shell getprop ro.hardware
echo "-- /dev nodes (shell view) --"
$A shell ls -l /dev/qemu_pipe /dev/goldfish_pipe /dev/socket/qemud 2>&1
echo "-- Sensor names (goldfish) --"
$A shell dumpsys sensors 2>/dev/null | grep -ioE '"?(goldfish|virtio)[^",]*' | sort -u | head
echo "-- Kernel command line --"
$A shell cat /proc/cmdline

echo "== 2. Capture during instrumentation =="
$A shell am force-stop $PKG
($A shell am instrument -w -e class ${PKG}.ReportUiSmokeTest#activityLaunchesAndScreenshotCaptured \
    ${PKG}.test/androidx.test.runner.AndroidJUnitRunner >/dev/null 2>&1) &
for i in $(seq 1 40); do
  PID=$($A shell pidof $PKG 2>/dev/null | tr -d '\r')
  [ -n "$PID" ] && break; sleep 0.5
done
if [ -n "${PID:-}" ]; then
  echo "instrumented pid=$PID"
  echo "-- cmdline (check argv0 for the Instr: prefix) --"
  $A shell cat /proc/$PID/cmdline | tr '\0' ' '; echo
  echo "-- Thread names containing instr --"
  $A shell "for t in /proc/$PID/task/*; do c=\$(cat \$t/comm 2>/dev/null); case \"\$c\" in [Ii]nstr:*) echo \"\$c\";; esac; done"
  $A shell ps -T -p $PID 2>/dev/null | grep -i instr
else
  echo "!! No instrumented process captured. Retry if the test ended too soon."
fi
wait

echo "== 3. Normal launch (expect no new findings outside instrumentation) =="
$A install -r -t "$APK" >/dev/null && $A install -r -t "$TESTAPK" >/dev/null

# Locate tap positions by language-independent Compose resource IDs.
tap_by_id() { # $1 = node resource ID
  $A shell uiautomator dump /sdcard/tap.xml >/dev/null 2>&1
  # Parse both corners from the bounds attribute.
  local raw=$($A shell cat /sdcard/tap.xml | tr '<' '\n<' | tr -d '\r' | grep -F "$1" | head -1 | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | grep -oE '[0-9]+')
  if [ -z "$raw" ]; then echo "!! Node not found: $1"; return 1; fi
  local l=$(echo $raw | awk '{print $1}'); local t=$(echo $raw | awk '{print $2}')
  local r=$(echo $raw | awk '{print $3}'); local b=$(echo $raw | awk '{print $4}')
  $A shell input tap $(( (l + r) / 2 )) $(( (t + b) / 2 ))
}

$A shell am force-stop $PKG
$A shell am start -n $PKG/.MainActivity >/dev/null
sleep 3
tap_by_id 'resource-id="start_scan"'    # L2 is selected by default
sleep 10
tap_by_id 'resource-id="tab_evidence"'
sleep 2
$A shell uiautomator dump /sdcard/verify.xml >/dev/null 2>&1
$A shell cat /sdcard/verify.xml | grep -oE '(automation\.instrumented|emulator\.avd_name|emulator\.sensor_goldfish|emulator\.hw\.qemu|app\.appium|app\.test_orchestrator|automation\.known[^"< ]*)' | sort | uniq -c
echo "-- All threat text --"
$A shell cat /sdcard/verify.xml | grep -oE '[^<>]{6,120}' | grep -vE '^\s*$' | head -60

if [ "$MODE" = "--realdevice" ]; then
  echo "== 4. Physical device false positive checks =="
  echo "-- avd_name must be empty --"
  $A shell getprop ro.boot.qemu.avd_name; $A shell getprop ro.kernel.qemu.avd_name
  echo "-- Expect no goldfish sensors --"
  $A shell dumpsys sensors 2>/dev/null | grep -ic goldfish
  echo "-- /dev should contain no goldfish or qemu nodes --"
  $A shell ls /dev/goldfish_pipe /dev/qemu_pipe 2>&1
  echo "-- The scan should have no automation.instrumented / emulator.avd_name / emulator.sensor_goldfish --"
fi

echo "== 5. Device suite (expect only emulator findings on a clean emulator) =="
./gradlew :app:connectedDebugAndroidTest || echo "!! Connected tests failed. Check the report."
