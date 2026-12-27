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
