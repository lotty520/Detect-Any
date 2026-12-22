# Validate the single report for this run. Exit 2 for a missing report and 3 for an invalid report.
function reject(why) {
    print "ENV-ERROR: " why > "/dev/stderr"
    exit 3
}
format == "tpdiag" && index($0, "APATCH-DIAG ") {
    line = $0
    sub(/^.*APATCH-DIAG /, "", line)
    if (line ~ ("(^| )run=" run "( |$)")) {
        diagCount++
        if (line ~ ("^v=1 run=" run " abi=(arm64-v8a|armeabi-v7a|unknown) outcome=(MATCH|NO_MATCH|UNSUPPORTED|NOT_RUN|UNKNOWN) reason=(NONE|NATIVE_ERROR|OTHER_RETURN|ABI|CONFIG|GATED|NO_RESULT) errno=(-|[1-9][0-9]?[0-9]?[0-9]?) END=" run "$")) {
            split(line, d, " ")
            diag = substr(d[3],5) " " substr(d[4],9) " " substr(d[5],8) " " substr(d[6],7)
        }
    }
}
index($0, "SCAN-REPORT v=2 run=" run " ") {
    sub(/^.*SCAN-REPORT /, "")
    report = $0
    count++
}
END {
    if (!count) {
        print "ENV-ERROR: Missing v2 report for this run" > "/dev/stderr"
        exit 2
    }
    if (count != 1) reject("Duplicate report")
    split(report, fields, " ")
    if (fields[1] != "v=2" || fields[2] != "run=" run || fields[3] != "tier=L2" ||
        fields[5] != "valid=true" || fields[6] !~ /^rows=/) reject("Invalid report header or scan plan")
    split("C1_PATH C2_MOUNT C3_PROPERTY C4_ENDPOINT C5_APP_FINGERPRINT C6_MEMORY_MAP C7_CODE_INTEGRITY C8_BEHAVIOR C9_INSTRUMENTATION C10_VIRTUAL_ENV C11_BEHAVIORAL C12_SCREEN_SHARE", ids)
    for (i=1; i<=12; i++) expected[ids[i]]=1
    if (split(substr(fields[6],6), rows, ",") != 12) reject("Unexpected collector count")
    for (i=1; i<=12; i++) {
        if (split(rows[i], parts, ":") != 3 || !(parts[1] in expected)) reject("Unknown or duplicate collector")
        delete expected[parts[1]]
        if (rows[i] == "C1_PATH:DEGRADED:PLATFORM_LIMIT") c1=1
        else if (rows[i] == "C4_ENDPOINT:DEGRADED:PLATFORM_LIMIT") c4=1
        else if (parts[2] != "OK" || parts[3] != "NONE") reject("Incomplete collection for " parts[1] (parts[3]=="TIMEOUT" ? " TIMEOUT" : ""))
    }
    if (fields[4] != ((c1 || c4) ? "state=LIMITED" : "state=COMPLETE")) reject("Inconsistent coverage")
    if (fields[7] !~ /^score=[0-9]+$/ || substr(fields[7],7)+0 > 100 ||
        fields[8] !~ /^conclusive=(true|false)$/ || fields[9] !~ /^findings=[0-9]+$/) reject("Invalid result fields")
    if (!sub(" END=" run "$", "", report)) reject("Truncated report")
    for (i=1; i<=9; i++) if (!sub(/^[^ ]+ /, "", report)) reject("Missing report fields")
    gsub(/\[[^]]*\]/, "", report)
    n = split(report, hits, ";")
    if (n != substr(fields[9],10)+0) reject("Incorrect finding count")
    for (i=1; i<=n; i++) if (hits[i] !~ /^[^ ();]+\([ABC]\)$/) reject("Malformed finding")
    if (c1) print "  [LIMITED] C1_PATH PLATFORM_LIMIT" > "/dev/stderr"
    if (c4) print "  [LIMITED] C4_ENDPOINT PLATFORM_LIMIT" > "/dev/stderr"
    coverage = c1 ? (c4 ? "C1_C4_PLATFORM_LIMIT" : "C1_PLATFORM_LIMIT") : (c4 ? "C4_PLATFORM_LIMIT" : "COMPLETE")
    if (format == "tp" || format == "tpdiag") printf "%s ", coverage
    print substr(fields[7],7), substr(fields[8],12), report
    if (format == "tpdiag") {
        if (!diagCount) print "MISSING"
        else if (diagCount != 1 || !diag) print "INVALID"
        else print diag
    }
}
