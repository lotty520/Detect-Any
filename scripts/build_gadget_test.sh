#!/usr/bin/env bash
# Build only the isolated C9 test APK. No network, installation or device changes.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
gadget=.adversarial/frida-gadget-vanilla
digest=5e89eb45fdbf7606ae45b2f7436c287baa1bf0752f8d0022c3aa5bbf5711cf9b
if [[ ! -f "${gadget}" || "$(shasum -a 256 "${gadget}" | cut -d' ' -f1)" != "${digest}" ]]; then
    echo "Missing or mismatched official Frida Gadget 17.26.2 Android arm64" >&2
    exit 1
fi
sdk=${ANDROID_HOME:-${HOME}/Library/Android/sdk}
ndk="${sdk}/ndk/25.2.9519653/toolchains/llvm/prebuilt"
case "$(uname -s)" in
    Darwin) host=darwin-x86_64 ;;
    Linux) host=linux-x86_64 ;;
    *) echo "Unsupported NDK host" >&2; exit 1 ;;
esac
compiler="${ndk}/${host}/bin/aarch64-linux-android24-clang"
out=collectors/instrument-probe/build/gadget-test-assets
mkdir -p "${out}"
for n in 1 2 3; do
    # An inert text segment makes this a loadable code fixture. No JNI or constructors.
    printf '%s\n' 'void window_marker(void) {}' | \
        "${compiler}" -x c -shared -fPIC -nostdlib -Wl,-z,max-page-size=16384 \
        -Wl,-z,common-page-size=16384 -Wl,-soname,"libwindow${n}.so" \
        -o "${out}/window${n}.bin" -
done
cp "${gadget}" "${out}/gadget.bin"
./gradlew --offline -PDA_GADGET_TEST=true :collectors:instrument-probe:assembleDebugAndroidTest
