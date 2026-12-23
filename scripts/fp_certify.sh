#!/usr/bin/env bash
# False positive certification. See site/accuracy.md.
# Usage: scripts/fp_certify.sh <serial> [--new]
# Inspect the inputs and run an instrumented L2 scan against the model baseline.
# For an unknown device, review each finding before creating a local baseline.
# Exit codes: 0 passed, 1 failed checks, 2 missing baseline, 3 environment error.
set -u
cd "$(dirname "$0")/.."

SERIAL="${1:?Usage: $0 <serial> [--new]}"
MODE="${2:-}"
A="adb -s $SERIAL"
PKG=com.detectany.app
APK=app/build/outputs/apk/debug/app-debug.apk
TESTAPK=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
BASE_DIR=scripts/baselines

echo "=================================================================="
echo " FP Certification · $SERIAL"
echo "=================================================================="

MODEL=$($A shell getprop ro.product.model 2>/dev/null | tr -d '\r')
API=$($A shell getprop ro.build.version.sdk 2>/dev/null | tr -d '\r')
[ -n "$MODEL" ] || { echo "ENV-ERROR: Device unreachable"; exit 3; }
echo "device: $MODEL (API $API)  $(date '+%F %T')"

L1_FAIL=0

# Check selected inputs before running the scan.
echo ""
echo "--- L1 input checks ---"

l1() { # $1=name $2=expected(ABSENT/EMPTY/ZERO) $3=observed
  local name=$1 expect=$2 val="$3"
  if [ -z "$val" ]; then echo "  [OK]   $name ($expect)"
  else echo "  [FAIL] $name ($expect) → observed: $(echo "$val" | head -c 120)"; L1_FAIL=1; fi
}

# Keep the host control independent of the app under test. Never print the device inventory.
pkgs=$(set -o pipefail
  $A shell pm list packages | python3 -c '
import json, sys
with open("local/fp-package-markers.json", encoding="utf-8") as source:
    markers = json.load(source)
if not isinstance(markers, list) or not markers or not all(isinstance(v, str) and v.strip() for v in markers):
    sys.exit("Invalid local package markers")
names = [line.lower() for line in sys.stdin if line.startswith("package:")]
if not names:
    sys.exit("Package inventory unavailable")
matches = sum(any(marker.lower() in name for marker in markers) for name in names)
if matches:
    print(f"{matches} matching packages")
') || { echo "ENV-ERROR: Check local/fp-package-markers.json and device access"; exit 3; }
l1 "root/hook/automation packages" ABSENT "$pkgs"

qemu=$($A shell getprop ro.kernel.qemu 2>/dev/null | tr -d '\r' | grep -x "1")
l1 "ro.kernel.qemu=1" ABSENT "$qemu"
avdn=$($A shell getprop ro.boot.qemu.avd_name 2>/dev/null | tr -d '\r')
l1 "ro.boot.qemu.avd_name" EMPTY "$avdn"

goldfish=$($A shell dumpsys sensors 2>/dev/null | tr -d '\r' | grep -ci goldfish | grep -v '^0$')
l1 "goldfish sensors" ZERO "$goldfish"

devnodes=$($A shell "ls /dev/qemu_pipe /dev/goldfish_pipe 2>/dev/null" | tr -d '\r')
l1 "/dev qemu/goldfish nodes" ABSENT "$devnodes"

modoverlay=$($A shell cat /proc/self/mountinfo 2>/dev/null | tr -d '\r' | grep " overlay " | grep -c "/data/adb" | grep -v '^0$')
l1 "overlay upperdir under /data/adb (module mount)" ZERO "$modoverlay"

# Record context without changing the result.
echo "  [info] Accessibility service count: $($A shell settings get secure enabled_accessibility_services 2>/dev/null | tr -d '\r' | awk -F: '$0 != "null" && NF {print NF; found=1} END {if (!found) print "unknown"}')"
echo "  [info] Overlay mount count: $($A shell cat /proc/self/mountinfo 2>/dev/null | tr -d '\r' | grep -c ' overlay ')"

if [ "$L1_FAIL" = 1 ]; then
  echo ""
  echo "L1 FAIL. Review the probe criteria and verify the device before scanning."
  exit 1
fi
echo "  → L1 input checks passed"

# Run the instrumented full scan.
echo ""
echo "--- L2 full scan on a clean device ---"
$A install -r -t "$APK" >/dev/null 2>&1 || { echo "ENV-ERROR: App installation failed. Check the device for a confirmation prompt."; exit 3; }
$A install -r -t "$TESTAPK" >/dev/null 2>&1 || { echo "ENV-ERROR: Test APK installation failed"; exit 3; }

source scripts/certify_scan.sh || exit 3
REPORT=$(certify_l2_scan "${SERIAL}" "${PKG}") || exit 3
read -r SCORE CONCL FINDINGS <<< "${REPORT}"
echo "  score=$SCORE conclusive=$CONCL findings=$(echo "$FINDINGS" | tr ';' '\n' | grep -c . || true)"
echo "$FINDINGS" | tr ';' '\n' | sed 's/^ *//' | grep -v '^$' | sed 's/^/    /'

# Find the model baseline.
BASE=""
for cand in "$BASE_DIR/$MODEL.json" "$BASE_DIR/$(echo "$MODEL" | tr '[:upper:]' '[:lower:]').json" "$BASE_DIR/$(echo "$MODEL" | tr -d ' ' | tr '[:upper:]' '[:lower:]').json"; do
  [ -f "$cand" ] && BASE="$cand" && break
done

if [ -z "$BASE" ]; then
  cat <<EOF

[NEW-DEVICE] model "$MODEL" has no baseline in $BASE_DIR/

  1. Grade every finding above MANUALLY: test-harness artifacts -> testHarness;
     legitimate OEM form -> expected; anything doubtful -> treat as FP first
     (fix the probe) -- never guess things into the baseline
  2. Create "$BASE_DIR/$MODEL.json" (make the directory first if needed):
     { "model": "$MODEL", "api": $API, "recorded": "$(date '+%F')",
       "testHarness": ["automation.instrumented(B)"],
       "expected": ["prefix(C)"],
       "maxScore": $((SCORE + 10)),
       "conclusive": false }
  3. Re-run this script -- it should PASS
EOF
  exit 2
fi

# Match each finding by rule prefix and exact grade.
echo ""
echo "--- Baseline diff ($BASE) ---"
RESULT=$(awk -v findings="$FINDINGS" -v basefile="$BASE" '
BEGIN {
  n = split(findings, F, ";")
  # Track test harness observations separately from the expected device state.
  harness = 0
  while ((getline line < basefile) > 0) {
    if (line ~ /"testHarness"/) harness = 1
    if (line ~ /"expected"/) harness = 0
    while (match(line, /"[^"]+\([ABC]\)"/)) {
      ent = substr(line, RSTART + 1, RLENGTH - 2)
      sub(/\)[[:space:]]*$/, "", ent)
      split(ent, p, "(")
      m = ++cnt; P[m] = p[1]; C[m] = p[2]; H[m] = harness
      line = substr(line, RSTART + RLENGTH)
    }
    if (line ~ /"maxScore"/) { match(line, /[0-9]+/); maxscore = substr(line, RSTART, RLENGTH) }
  }
  unmatched = 0
  for (i = 1; i <= n; i++) {
    f = F[i]; gsub(/^[[:space:]]+|[[:space:]]+$/, "", f)
    if (f == "") continue
    rid = f; sub(/\(.*/, "", rid)
    conf = f; sub(/.*\(/, "", conf); sub(/\).*/, "", conf)
    hit = 0
    for (j = 1; j <= cnt; j++) {
      if (index(rid, P[j]) == 1 && conf == C[j]) {
        printf "  [OK]   %s (%s)\n", f, (H[j] ? "test harness" : "expected device state")
        hit = 1; used[j] = 1; break
      }
    }
    if (!hit) { printf "  [FAIL] %s ← outside baseline (possible false positive)\n", f; unmatched++; if (conf == "A") aplus++ }
  }
  drift = 0
  for (j = 1; j <= cnt; j++) if (!used[j] && !H[j]) { drift++ }
  if (drift > 0) printf "  [WARN] %d expected entries missing. Review baseline drift.\n", drift
  printf "STATS %d %d %d %d\n", unmatched, aplus + 0, maxscore + 0, drift
}' )
echo "$RESULT" | grep -v '^STATS'
STATS=$(echo "$RESULT" | grep '^STATS')
UNMATCHED=$(echo "$STATS" | awk '{print $2}')
APLUS=$(echo "$STATS" | awk '{print $3}')
BASE_MAX=$(echo "$STATS" | awk '{print $4}')

# Apply the baseline thresholds.
echo ""
echo "--- Verdict ---"
VERDICT=PASS
[ "$APLUS" -gt 0 ] && { echo "  [FAIL] Grade A findings: $APLUS"; VERDICT=FAIL; }
[ "$UNMATCHED" -gt 0 ] && { echo "  [FAIL] Unexpected findings: $UNMATCHED"; VERDICT=FAIL; }
[ -n "$BASE_MAX" ] && [ "$SCORE" -gt "$BASE_MAX" ] 2>/dev/null && { echo "  [FAIL] score $SCORE > baseline maxScore $BASE_MAX"; VERDICT=FAIL; }
[ "$CONCL" = "true" ] && { echo "  [FAIL] conclusive=true"; VERDICT=FAIL; }
[ "$VERDICT" = "PASS" ] && echo "  All checks passed: no grade A or unexpected findings / score≤${BASE_MAX:-n/a} / Inconclusive"

echo ""
echo "=================================================================="
if [ "$VERDICT" = "PASS" ]; then
  echo " ✓ FP CERTIFIED · $MODEL · score=$SCORE Inconclusive · $(date '+%F %T')"
  echo "   Keep certification records local and redact them before sharing."
  exit 0
else
  echo " ✗ FP CERTIFICATION FAILED · $MODEL · Do not commit or tag. See site/accuracy.md"
  exit 1
fi
