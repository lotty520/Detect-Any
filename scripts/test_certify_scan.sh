#!/usr/bin/env bash
# Test both certification paths against disposable fixtures without accessing devices.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/scripts/baselines" "$tmp/scripts/tp-profiles"
cp scripts/{fp_certify.sh,tp_certify.sh,tp_certify.py,tp_plan.json,certify_scan.sh,validate_scan.awk} "$tmp/scripts/"
cp scripts/fixtures/mock-baseline.json "$tmp/scripts/baselines/Mock Device.json"
cp scripts/fixtures/mock-serial.json "$tmp/scripts/tp-profiles/"
cd "$tmp"
export PATH="$tmp:$PATH" tmp
mkdir local
printf '%s\n' '["org.example.fixture"]' > local/fp-package-markers.json
cat > "$tmp/adb" <<'MOCK'
#!/usr/bin/env bash
set -eu
case "$*" in
  *"pm list packages"*)
    case "$sample" in
      marked) echo "package:org.example.Fixture" ;;
      unavailable) exit 1 ;;
      *) echo "package:org.example.control" ;;
    esac ;;
  *"getprop ro.product.model"*) echo "$model" ;;
  *"getprop ro.build.version.sdk"*) echo 35 ;;
  *"am instrument"*)
    while [ "$1" != scanRun ]; do shift; done
    echo "$2" > "$tmp/run"
    if [ "$sample" = failure ]; then echo 'FAILURES!!!'; else echo 'OK (1 test)'; fi ;;
  *"logcat -d"*)
    run=$(cat "$tmp/run")
    [ "$sample" != stale ] || run=previous
    line="SCAN-REPORT v=2 run=$run tier=L2 state=COMPLETE valid=true rows=$rows $result END=$run"
    case "$sample" in
      old) line="SCAN-REPORT $result" ;;
      wrong) line=${line/tier=L2/tier=L1} ;;
      duplicate) echo "$line" ;;
      short) line=${line% END=*} ;;
      missing) line=${line/,C12_SCREEN_SHARE:OK:NONE/} ;;
      repeat) line=${line/C2_MOUNT/C1_PATH} ;;
      conflict) line=${line/COMPLETE/LIMITED} ;;
      count) line=${line/findings=/findings=8} ;;
      blocked) line=${line/C6_MEMORY_MAP:OK:NONE/C6_MEMORY_MAP:BLOCKED:BLOCKED} ;;
      timeout)
        line=${line/COMPLETE/INCOMPLETE}
        line=${line/C4_ENDPOINT:OK:NONE/C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT}
        line=${line/C6_MEMORY_MAP:OK:NONE/C6_MEMORY_MAP:BLOCKED:TIMEOUT}
        line=${line/C7_CODE_INTEGRITY:OK:NONE/C7_CODE_INTEGRITY:BLOCKED:TIMEOUT}
        line=${line/C9_INSTRUMENTATION:OK:NONE/C9_INSTRUMENTATION:BLOCKED:TIMEOUT} ;;
      unknown) line=${line/C4_ENDPOINT:OK:NONE/C4_ENDPOINT:DEGRADED:DEGRADED} ;;
      patherror) line=${line/COMPLETE/LIMITED}; line=${line/C1_PATH:OK:NONE/C1_PATH:DEGRADED:DEGRADED} ;;
      pathblocked) line=${line/COMPLETE/INCOMPLETE}; line=${line/C1_PATH:OK:NONE/C1_PATH:BLOCKED:BLOCKED} ;;
      limited_path|limited_both)
        line=${line/COMPLETE/LIMITED}
        line=${line/C1_PATH:OK:NONE/C1_PATH:DEGRADED:PLATFORM_LIMIT}
        if [ "${sample}" = limited_both ]; then line=${line/C4_ENDPOINT:OK:NONE/C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT}; fi ;;
      limited*) line=${line/COMPLETE/LIMITED}; line=${line/C4_ENDPOINT:OK:NONE/C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT} ;;
    esac
    echo "$line" ;;
esac
MOCK
chmod +x "$tmp/adb"
[ "$(command -v adb)" = "$tmp/adb" ]
rows=""
for id in C1_PATH C2_MOUNT C3_PROPERTY C4_ENDPOINT C5_APP_FINGERPRINT C6_MEMORY_MAP C7_CODE_INTEGRITY C8_BEHAVIOR C9_INSTRUMENTATION C10_VIRTUAL_ENV C11_BEHAVIORAL C12_SCREEN_SHARE; do
  rows="${rows:+$rows,}$id:OK:NONE"
done
export rows result sample model
for kind in fp tp; do
  for sample in stale failure old wrong duplicate short missing repeat conflict count blocked timeout unknown patherror pathblocked complete limited limited_path limited_both fail limited_fail new limited_new; do
    model="Mock Device"
    serial=offline
    result='score=36 conclusive=false findings=3 automation.instrumented(B);screenshare.adb_enabled(C);mount.overlay.test(C)[test detail]'
    if [ "$kind" = tp ]; then
      serial=mock-serial
      result='score=84 conclusive=true findings=5 prop.verified_boot_lie(A);app.sukisu(B);app.apatch(B);prop.zygisk_denylists(B);app.hma(C)'
    fi
    case "$sample" in
      complete|limited|limited_path|limited_both) expected=0 ;;
      *fail) expected=1; result='score=36 conclusive=false findings=1 unexpected(C)' ;;
      *new) expected=2; model=unknown; serial=unknown ;;
      *) expected=3 ;;
    esac
    rc=0
    output=$(bash "scripts/${kind}_certify.sh" "$serial" 2>&1) || rc=$?
    if [ "$rc" != "$expected" ] || { [ "$expected" = 3 ] && [[ "$output" == *PASS* ]]; }; then
      echo "$kind/$sample expected=$expected actual=$rc"
      echo "$output"
      exit 1
    fi
    if [[ "$sample" = limited* ]]; then [[ "$output" = *PLATFORM_LIMIT* ]]; fi
    echo "$kind/$sample exit=$rc"
  done
done

model="Mock Device"
result='score=36 conclusive=false findings=3 automation.instrumented(B);screenshare.adb_enabled(C);mount.overlay.test(C)[test detail]'
for sample in marked unavailable invalid_markers missing_markers; do
  expected=3
  case "$sample" in
    marked) expected=1 ;;
    invalid_markers) echo '[]' > local/fp-package-markers.json ;;
    missing_markers) mv local/fp-package-markers.json local/disabled.json ;;
  esac
  rc=0
  output=$(bash scripts/fp_certify.sh offline 2>&1) || rc=$?
  [ "$rc" = "$expected" ] && [[ "$output" != *org.example* ]] && [[ "$output" != *PASS* ]] ||
    { echo "fp/$sample expected=$expected actual=$rc"; exit 1; }
  echo "fp/$sample exit=$rc"
done
