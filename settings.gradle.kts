pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "Detect-Any"

val pilot = providers.gradleProperty("DA_PILOT").orNull == "true"
val online = providers.gradleProperty("DA_ONLINE").orNull == "true"
require(!online || !pilot) { "Build the online and pilot distributions separately" }
if (pilot || online) includeBuild("protocol")
if (online) include(":online-sdk")
if (pilot) {
    include(":collector-sdk")
    include(":shark-transport")
    include(":pilot-collector")
}

// Application and library modules.
include(":app")

include(":core:model")
include(":core:runtime-identity")
include(":core:engine")
include(":core:rules")
include(":core:native-platform")

include(":collectors:fs-probe")
include(":collectors:properties")
include(":collectors:endpoints")
include(":collectors:app-fingerprint")
include(":collectors:memory-map")
include(":collectors:code-integrity")
include(":collectors:behavior-probe")
include(":collectors:instrument-probe")
include(":collectors:virtual-env")
include(":collectors:behavior-check")
include(":collectors:screen-share")

include(":feature:attestation")
include(":feature:report")

include(":data:signature")

include(":compat:platform")

include(":selfguard")

// Desktop signing tool excluded from the APK.
include(":tools:sigdb")
