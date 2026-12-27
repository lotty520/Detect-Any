plugins { `java-library` }

// Independent Android and Java builds must produce a byte-identical wire artifact.
tasks.jar {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

val protobufVersion: String by rootProject.extra
val protoc by configurations.creating
val platform = when {
    System.getProperty("os.name").startsWith("Mac") -> "osx"
    System.getProperty("os.name").startsWith("Windows") -> "windows"
    else -> "linux"
}
val arch = when (System.getProperty("os.arch")) {
    "amd64", "x86_64" -> "x86_64"
    "aarch64", "arm64" -> "aarch_64"
    else -> error("Unsupported protoc architecture")
}

dependencies {
    protoc("com.google.protobuf:protoc:$protobufVersion:$platform-$arch@exe")
    api("com.google.protobuf:protobuf-javalite:$protobufVersion")
}

val sources = layout.projectDirectory.dir("src/main/proto")
val generated = layout.buildDirectory.dir("generated/proto")
val descriptor = layout.buildDirectory.file("contract.pb")
val generateProto by tasks.registering(Exec::class) {
    inputs.files(protoc, sources)
    outputs.dir(generated)
    outputs.file(descriptor)
    doFirst {
        val binary = layout.buildDirectory.file("tools/protoc.exe").get().asFile
        binary.parentFile.mkdirs()
        protoc.singleFile.copyTo(binary, overwrite = true)
        check(binary.setExecutable(true))
        val output = generated.get().asFile
        output.deleteRecursively()
        output.mkdirs()
        commandLine(binary, "-I$sources", "--java_out=lite:$output",
            "--descriptor_set_out=${descriptor.get().asFile}", "contract.proto", "mount_trial.proto",
            "endpoint_trial.proto", "app_trial.proto", "memory_trial.proto", "runtime_trial.proto", "platform_trial.proto")
    }
}
sourceSets.main { java.srcDir(generated) }
sourceSets.test { java.srcDir("src/sharedTest/java") }
tasks.compileJava { dependsOn(generateProto) }

sourceSets.test { java.srcDir("src/onlineTest/java") }
