# Build and contribute

## Android setup

Install JDK 17 and configure Android SDK 35 with NDK 25.2.9519653 and CMake 3.22.1. Set `ANDROID_HOME` to your SDK directory or configure `sdk.dir` in a local `local.properties` file. The Gradle wrapper is included.

```bash
git clone https://github.com/lotty520/Detect-Any.git
cd Detect-Any
./gradlew :app:assembleDebug
```

The debug APK is at `app/build/outputs/apk/debug/app-debug.apk`. Use an Android 7.0+ device that supports `arm64-v8a` or `armeabi-v7a`. The packaging gate checks ZIP alignment and native load segments for 16 KB pages.

## Run checks

```bash
./gradlew test
./gradlew :app:lintDebug :app:verify16kAlignment
python3 -B scripts/test_tp_matrix.py
bash scripts/test_certify_scan.sh
```

The two script tests use simulated devices and require Bash and Python 3.9 or newer. For Android integration tests, connect an authorized test device or start a compatible emulator and run `./gradlew :app:connectedDebugAndroidTest`. Review the [clean-device procedure](accuracy.md) before changing probes or evidence grades.

## Find the implementation

| Path | Responsibility |
| --- | --- |
| `app/` | Scan plans, orchestration and Android UI |
| `core/model/`, `core/engine/`, `core/rules/` | Collector contract, scheduling, grading and rule evaluation |
| `collectors/` | Domain-specific observations and analysis |
| `core/native-platform/` | C++ probes and the Java Native Interface (JNI) bridge |
| `compat/platform/` | Android capability checks |
| `data/signature/`, `tools/sigdb/` | Bundled signatures, signed updates and desktop tooling |
| `feature/attestation/`, `feature/report/` | Key attestation, report presentation and export |
| `selfguard/` | App integrity checks |

## Edit the guide

Edit the English Markdown in `site/`. Add new pages to the navigation in `mkdocs.yml`. Stage your changes before running the repository check. Use a Python virtual environment for the site build.

```bash
python3 -B scripts/check_public_docs.py
python3 -m pip install mkdocs-material
mkdocs build --strict
```

Open `build/site/index.html` or run `mkdocs serve` to preview the site. Read the [contribution checklist](https://github.com/lotty520/Detect-Any/blob/main/CONTRIBUTING.md) before submitting a change.
