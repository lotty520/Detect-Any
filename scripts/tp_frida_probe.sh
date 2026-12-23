#!/usr/bin/env bash
# Controlled instrumentation regression test. Use only an authorized, disposable test device.
set -u
cd "$(dirname "$0")/.."
SERIAL="${1:?Usage: $0 <serial> [--port N]}"
PORT=27042
[ "${2:-}" = "--port" ] && PORT="${3:-27042}"
A="adb -s $SERIAL"
PKG=com.detectany.app
ADV=.adversarial
OUT=$ADV/results
mkdir -p "$OUT"

echo "=========================================================="
echo " TP frida-probe · $SERIAL · port $PORT · $(date '+%F %T')"
echo "=========================================================="

# Check local and device prerequisites.
$A shell su -c id >/dev/null 2>&1 || { echo "ENV-ERROR: Root unavailable"; exit 3; }
command -v frida >/dev/null || { echo "ENV-ERROR: Missing host CLI"; exit 3; }
python3 -c "import frida" 2>/dev/null || { echo "ENV-ERROR: Missing Python module"; exit 3; }

# Locate the UI element from its bounds.
tap() {
  for i in 1 2 3; do
    $A shell uiautomator dump /sdcard/t.xml >/dev/null 2>&1; sleep 1
    local r=$($A shell cat /sdcard/t.xml 2>/dev/null | tr '<' '\n<' | tr -d '\r' | grep -F "$1" | head -1 | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | grep -oE '[0-9]+' | tr '\n' ' ')
    [ -n "$r" ] && { read -r l t rr b <<< "$r"; $A shell input tap $(( (l+rr)/2 )) $(( (t+b)/2 )); return 0; }
  done
  echo "  !! tap MISS: $1"; return 1
}

# Collect the exported report for the current label.
run_scan_export() {
  local tag=$1
  $A shell am force-stop $PKG
  $A shell am start -n $PKG/.MainActivity >/dev/null; sleep 4
  tap 'resource-id="start_scan"' || return 1
  sleep 12
  # Use the report export action in Settings.
  tap 'resource-id="tab_settings"' || return 1; sleep 2
  tap 'resource-id="export_report"' || return 1; sleep 3
  local newest=$($A shell "ls -t /sdcard/Android/data/$PKG/files/ 2>/dev/null | head -1" | tr -d '\r')
  [ -n "$newest" ] || { echo "  !! No export found"; return 1; }
  $A pull "/sdcard/Android/data/$PKG/files/$newest" "$OUT/scan-$tag.json" >/dev/null
  echo "  → $OUT/scan-$tag.json"
}

# Select instrumentation findings for comparison.
findings_of() { python3 -c "
import json,sys
d=json.load(open('$1'))
for f in d.get('findings',[]):
    if f['collector']=='C9_INSTRUMENTATION' or 'frida' in f['ruleId'] or 'mem.' in f['ruleId'] or 'integrity' in f['ruleId']:
        print(f\"{f['ruleId']}({f['confidence']})\")"; }

start_server() { # $1=local filename
  $A push "$1" /data/local/tmp/fsp >/dev/null
  $A shell su -c "chmod 755 /data/local/tmp/fsp; killall fsp 2>/dev/null; nohup /data/local/tmp/fsp -l 0.0.0.0:$PORT >/dev/null 2>&1 &" >/dev/null
  sleep 2
  $A shell su -c "pgrep -f fsp" >/dev/null && echo "  server running (port $PORT)" || { echo "  !! server did not start. Record this as a startup failure."; return 1; }
}
stop_server() { $A shell su -c "killall fsp" >/dev/null 2>&1; sleep 1; }

attach_and_scan() { # $1=label
  local tag=$1
  $A shell am start -n $PKG/.MainActivity >/dev/null; sleep 3
  python3 "$ADV/attach_keepalive.py" $PKG 35 >"$OUT/attach-$tag.log" 2>&1 &
  local att=$!
  sleep 3
  if ! grep -q attached "$OUT/attach-$tag.log" 2>/dev/null; then
    echo "  !! Attach failed: $(tail -2 "$OUT/attach-$tag.log" 2>/dev/null)"; kill $att 2>/dev/null; return 1
  fi
  echo "  attached ✓ Starting scan"
  tap 'resource-id="start_scan"' && sleep 12
  tap 'resource-id="tab_settings"'; sleep 2; tap 'resource-id="export_report"'; sleep 3
  local newest=$($A shell "ls -t /sdcard/Android/data/$PKG/files/ 2>/dev/null | head -1" | tr -d '\r')
  [ -n "$newest" ] && $A pull "/sdcard/Android/data/$PKG/files/$newest" "$OUT/scan-$tag.json" >/dev/null && echo "  → scan-$tag.json"
  kill $att 2>/dev/null; wait $att 2>/dev/null
}

$A install -r -t app/build/outputs/apk/debug/app-debug.apk >/dev/null 2>&1 || { echo "ENV-ERROR: Installation failed"; exit 3; }

# Control run.
echo "--- [0] Control run ---"
run_scan_export control

# Test runs.
for variant in vanilla hluda-sim renamed; do
  echo "--- [$variant] ---"
  stop_server
  if start_server "$ADV/frida-server-$variant"; then
    attach_and_scan "$variant" || true
  else
    echo "  [DATA] $variant failed to start. Exclude this run from detection results."
  fi
  stop_server
done

# Compare results.
echo ""
echo "================ Detection summary ================"
for tag in control vanilla hluda-sim renamed; do
  f="$OUT/scan-$tag.json"
  echo "[$tag]"; [ -f "$f" ] && findings_of "$f" | sed 's/^/    /' || echo "    (no report)"
done
echo "Review the findings against the control and reference runs."
echo "      Record which findings are consistent across runs."
