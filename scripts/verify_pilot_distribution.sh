#!/usr/bin/env bash
# Run from the repository root. Pass --offline to require pre-cached dependencies.
set -euo pipefail

java_build() {
    env -u ANDROID_HOME -u ANDROID_SDK_ROOT -u ANDROID_NDK_HOME -u ANDROID_NDK_ROOT ./gradlew "$@"
}

if [[ ${1:-} == --backend ]]; then
    backend=${2:?Provide the independently built Java repository ZIP}
    shift 2
    test -f "${backend}" || { echo "Missing backend repository" >&2; exit 1; }
    stage=(stage --backend "${backend}")
    if [[ ${1:-} == --http-service ]]; then
        adapter=${2:?Provide the standalone Shark HTTP adapter JAR}
        test -f "${adapter}" || { echo "Missing HTTP service" >&2; exit 1; }
        stage+=(--http-service "${adapter}")
        shift 2
        if [[ ${1:-} == --https-transport ]]; then
            stage+=(--https-transport "${2:?Provide the Android transport AAR}")
            shift 2
        fi
    fi
    java_build "$@" -p protocol -PDA_PILOT_BINARIES=true \
        :wire:jar :wire:generatePomFileForPilotPublication \
        :collector-runtime:jar :collector-runtime:generatePomFileForPilotPublication
    ./gradlew "$@" -PDA_PILOT=true -PDA_PILOT_BINARIES=true pilotAndroidArtifacts
    work=$(python3 -B scripts/pilot_distribution.py "${stage[@]}")
    cat "${work}/archives/SHA256SUMS"
    DA_TEST_REPOSITORIES="${work}/archives" python3 -B scripts/test_pilot_distribution.py
else
    java_build "$@" -p protocol -PDA_PILOT_BINARIES=true pilotJavaArtifacts
    ./gradlew "$@" -PDA_PILOT=true -PDA_PILOT_BINARIES=true pilotAndroidArtifacts
    python3 -B scripts/pilot_distribution.py build
    python3 -B scripts/test_pilot_distribution.py
    work=$(python3 -B scripts/pilot_distribution.py stage)
fi
printf 'Staged consumer in %s\n' "${work}"
java_build "$@" -p "${work}/host" installDist
./gradlew "$@" -p "${work}" :pilot-collector:testDebugUnitTest \
    :pilot-collector:assembleDebug :pilot-collector:assembleDebugAndroidTest
python3 -B scripts/check_pilot_apks.py --consumer "${work}"
