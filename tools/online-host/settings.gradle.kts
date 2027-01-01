pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}

dependencyResolutionManagement {
    versionCatalogs { create("libs") { from(files("../../gradle/libs.versions.toml")) } }
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository { maven { url = uri(providers.gradleProperty("DA_ONLINE_REPOSITORY").getOrElse("../../build/online-repository")) } }
            filter { includeGroup("com.detectany") }
        }
        google()
        mavenCentral()
    }
}
rootProject.name = "online-host"
