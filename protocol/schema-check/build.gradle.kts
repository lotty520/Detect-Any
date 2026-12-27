plugins { `java-library` }

val protobufVersion: String by rootProject.extra
dependencies { testImplementation("com.google.protobuf:protobuf-java:$protobufVersion") }

tasks.test {
    dependsOn(":wire:generateProto")
    val descriptor = project(":wire").layout.buildDirectory.file("contract.pb")
    val policies = project(":wire").layout.projectDirectory.dir("src/main/resources")
    inputs.file(descriptor)
    inputs.dir(policies)
    systemProperty("descriptor", descriptor.get().asFile)
    systemProperty("policies", policies.asFile)
}
