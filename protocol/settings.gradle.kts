rootProject.name = "detectany-protocol"
dependencyResolutionManagement {
    versionCatalogs { create("libs") { from(files("../gradle/libs.versions.toml")) } }
}
include("wire", "schema-check", "collector-runtime")
