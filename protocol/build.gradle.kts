plugins { base }

val protobufVersion by extra("4.33.5")
val portable = mapOf(
    "collector-runtime" to setOf(":wire"),
    "wire" to setOf("com.google.protobuf:protobuf-javalite"),
)
val modules = portable

fun verifyEdges(module: String, dependencies: Set<String>) {
    val approved = requireNotNull(modules[module]) { "Unclassified module $module" }
    require(dependencies == approved) { "Unexpected dependencies of $module: $dependencies" }
}

val verifyIsolation by tasks.registering {
    doLast {
        check(subprojects.map { it.name }.toSet() == modules.keys + "schema-check")
        for (module in subprojects) {
            if (module.name == "schema-check") {
                check(!module.file("src/main").exists()) { "Descriptor checks are host tests only" }
                continue
            }
            for (configuration in listOf("compileClasspath", "runtimeClasspath")) {
                val dependencies = module.configurations[configuration].allDependencies.map {
                    when (it) {
                        is ProjectDependency -> it.dependencyProject.path
                        else -> "${it.group}:${it.name}"
                    }
                }.toSet()
                verifyEdges(module.name, dependencies)
            }
        }
        check(runCatching { verifyEdges("unknown", emptySet()) }.isFailure)
        check(runCatching { verifyEdges("collector-runtime", setOf(":wire", ":unapproved")) }.isFailure)
        check(runCatching { verifyEdges("wire", portable.getValue("wire") + ":schema-check") }.isFailure)
    }
}
tasks.check { dependsOn(verifyIsolation) }
val onlineVersion = libs.versions.online.get()
subprojects {
    apply(plugin = "java-library")
    repositories { mavenCentral() }
    group = "com.detectany"
    version = onlineVersion
    tasks.withType<JavaCompile>().configureEach {
        if (project.name != "schema-check") dependsOn(verifyIsolation)
        options.release.set(if (project.name in portable) 8 else 17)
        options.encoding = "UTF-8"
    }
    dependencies { "testImplementation"("junit:junit:4.13.2") }
}

run {
    val runtime = tasks.register("onlineRuntimeRepository") { dependsOn(verifyIsolation) }
    for (module in listOf(project(":wire"), project(":collector-runtime"))) {
        module.pluginManager.apply("maven-publish")
        module.extensions.configure<PublishingExtension> {
            publications.create<MavenPublication>("online") { from(module.components["java"]) }
            repositories.maven {
                name = "candidate"
                url = rootProject.file(providers.gradleProperty("DA_ONLINE_REPOSITORY").getOrElse("../build/online-repository")).toURI()
            }
        }
        module.tasks.withType<GenerateModuleMetadata>().configureEach { enabled = false }
        runtime.configure { dependsOn("${module.path}:publishOnlinePublicationToCandidateRepository") }
    }
}
