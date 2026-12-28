pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository { maven { url = uri("../../build/online-repository") } }
            filter { includeGroup("com.detectany") }
        }
        google()
        mavenCentral()
    }
}
rootProject.name = "online-host"
if (providers.gradleProperty("DA_CANDIDATE_TLS_RES").isPresent) include(":device")
if (providers.gradleProperty("DA_PLAIN_TLS_RES").isPresent) include(":plain")
