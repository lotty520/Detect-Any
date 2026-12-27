pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository { maven { url = uri("android-debug") } }
            filter { includeGroup("com.detectany") }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "pilot-binary-consumer"
include(":pilot-collector")
