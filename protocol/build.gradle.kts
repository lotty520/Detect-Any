plugins { base }

val protobufVersion by extra("4.33.5")
val portable = mapOf(
    "collector-runtime" to setOf(":wire"),
    "wire" to setOf("com.google.protobuf:protobuf-javalite"),
    "engine-model" to emptySet(),
    "strategy-engine" to setOf(":engine-model"),
    "formatter-engine" to setOf(":engine-model"),
    "admission" to setOf(":engine-model", ":wire"),
)

val modules = portable + mapOf(
    "evaluation-service" to setOf(":wire", ":engine-model", ":admission", ":strategy-engine", ":formatter-engine"),
    "session-host" to setOf(":evaluation-service"),
)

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
        check(runCatching { verifyEdges("session-host", setOf(":evaluation-service", ":strategy-engine")) }.isFailure)
        check(runCatching { verifyEdges("wire", portable.getValue("wire") + ":schema-check") }.isFailure)
    }
}
tasks.check { dependsOn(verifyIsolation) }
subprojects {
    apply(plugin = "java-library")
    repositories { mavenCentral() }
    group = "com.detectany"
    version = "1.0.0-pilot"
    tasks.withType<JavaCompile>().configureEach {
        if (project.name != "schema-check") dependsOn(verifyIsolation)
        options.release.set(if (project.name in portable) 8 else 17)
        options.encoding = "UTF-8"
    }
    dependencies { "testImplementation"("junit:junit:4.13.2") }
}

// Generate descriptors only. No repository or publishing credentials are configured.
if (providers.gradleProperty("DA_PILOT_BINARIES").orNull == "true") {
    val artifacts = tasks.register("pilotJavaArtifacts") { dependsOn(verifyIsolation) }
    subprojects {
        if (name != "schema-check") {
            apply(plugin = "maven-publish")
            extensions.configure<PublishingExtension> {
                publications.create<MavenPublication>("pilot") { from(components["java"]) }
            }
            tasks.withType<GenerateModuleMetadata>().configureEach { enabled = false }
            val outputs = listOf(tasks.named("jar"), tasks.named("generatePomFileForPilotPublication"))
            artifacts.configure { dependsOn(outputs) }
        }
    }
}

if (providers.gradleProperty("DA_ONLINE").orNull == "true") {
    val runtime = tasks.register("onlineRuntimeRepository") { dependsOn(verifyIsolation) }
    for (module in listOf(project(":wire"), project(":collector-runtime"))) {
        module.pluginManager.apply("maven-publish")
        module.extensions.configure<PublishingExtension> {
            publications.create<MavenPublication>("online") { from(module.components["java"]) }
            repositories.maven { name = "candidate"; url = rootProject.file("../build/online-repository").toURI() }
        }
        module.tasks.withType<GenerateModuleMetadata>().configureEach { enabled = false }
        runtime.configure { dependsOn("${module.path}:publishOnlinePublicationToCandidateRepository") }
    }
}
