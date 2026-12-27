import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.CheckedOutputStream
import java.util.zip.ZipFile

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
}

// P0-FR-006. AGP renumbers DEX files while packaging. Preserve multiplicity, not filenames.
fun guardDexCrc(values: List<Long>): Long {
    require(values.isNotEmpty()) { "No DEX inputs for SelfGuard" }
    val digest = CRC32()
    for (value in values.sorted()) {
        for (shift in 0..24 step 8) digest.update((value ushr shift).toInt())
    }
    return digest.value
}

fun guardBaseline(signer: ByteArray, crc: Long): ByteArray {
    val bytes = ByteBuffer.allocate(36).put(signer).putInt(crc.toInt()).array()
    // Same representation as guard.cpp. This mask is not a secret.
    return ByteArray(bytes.size) { (bytes[it].toInt() xor (0x5a + it * 73)).toByte() }
}

abstract class GenerateGuardBaseline : DefaultTask() {
    @get:OutputDirectory abstract val outputDir: DirectoryProperty
}

private fun Project.configureGuardBaseline() {
    val android = extensions.getByType<com.android.build.api.dsl.ApplicationExtension>()
    val components = extensions.getByType<com.android.build.api.variant.ApplicationAndroidComponentsExtension>()
    components.onVariants { variant ->
        val name = variant.name
        val suffix = name.replaceFirstChar { it.uppercase() }
        val type = android.buildTypes.getByName(name)
        val signing = type.signingConfig ?: return@onVariants
        val store = requireNotNull(signing.storeFile)
        val alias = requireNotNull(signing.keyAlias)
        val dexTasks = if (type.isMinifyEnabled) listOf("minify${suffix}WithR8")
            else listOf("mergeExtDex$suffix", "mergeLibDex$suffix", "mergeProjectDex$suffix")
        val dexInputs = files(dexTasks.map { layout.buildDirectory.dir("intermediates/dex/$name/$it") })
            .asFileTree.matching { include("**/*.dex") }
        val baseline = tasks.register<GenerateGuardBaseline>("generate${suffix}GuardBaseline") {
            dependsOn("validateSigning$suffix")
            dependsOn(dexTasks)
            inputs.files(dexInputs)
            inputs.file(store)
            inputs.property("keyAlias", alias)
            doLast {
                val keys = KeyStore.getInstance(signing.storeType ?: KeyStore.getDefaultType())
                store.inputStream().use { keys.load(it, signing.storePassword?.toCharArray()) }
                val signer = MessageDigest.getInstance("SHA-256").digest(keys.getCertificate(alias).encoded)
                val crcs = dexInputs.files.map { file ->
                    val crc = CRC32()
                    file.inputStream().use { it.copyTo(CheckedOutputStream(OutputStream.nullOutputStream(), crc)) }
                    crc.value
                }
                val output = outputDir.get().file("guard-v1.bin").asFile
                output.parentFile.mkdirs()
                output.writeBytes(guardBaseline(signer, guardDexCrc(crcs)))
            }
        }
        requireNotNull(variant.sources.assets).addGeneratedSourceDirectory(baseline, GenerateGuardBaseline::outputDir)

        // Fail on AGP layout/packaging changes before an incorrect baseline can ship.
        tasks.matching { it.name == "package$suffix" }.configureEach {
            doLast {
                val apkDir = layout.buildDirectory.dir("outputs/apk/$name").get().asFile
                val apk = apkDir.listFiles().orEmpty().single { it.extension == "apk" }
                ZipFile(apk).use { zip ->
                    val crcs = zip.entries().asSequence().filter { it.name.matches(Regex("classes[0-9]*[.]dex")) }
                        .map { it.crc }.toList()
                    val packaged = zip.getInputStream(requireNotNull(zip.getEntry("assets/guard-v1.bin")) { "Missing SelfGuard baseline" }).use { it.readBytes() }
                    val expected = baseline.get().outputDir.get().file("guard-v1.bin").asFile.readBytes()
                    check(expected.contentEquals(packaged) &&
                        guardBaseline(ByteArray(32), guardDexCrc(crcs)).takeLast(4) == packaged.takeLast(4)) {
                        "SelfGuard DEX baseline mismatch in ${apk.name}"
                    }
                    logger.lifecycle("[SelfGuard] ${apk.name}: ${crcs.size} DEX verified")
                }
            }
        }
    }
}

// Each host packages its own signer and DEX reference. Nothing is embedded in the library.
subprojects {
    if (path == ":app" || path == ":pilot-collector") {
        pluginManager.withPlugin("com.android.application") { configureGuardBaseline() }
    }
}

// Only the opt-in producer build exposes debug component descriptors.
if (providers.gradleProperty("DA_PILOT_BINARIES").orNull == "true") {
    require(providers.gradleProperty("DA_PILOT").orNull == "true")
    val pilotVersion = libs.versions.pilot.get()
    val artifacts = tasks.register("pilotAndroidArtifacts")
    for (module in listOf(project(":core:native-platform"), project(":collector-sdk"))) {
        module.group = "com.detectany"
        module.version = pilotVersion
        module.pluginManager.withPlugin("com.android.library") {
            module.pluginManager.apply("maven-publish")
            module.extensions.getByType<com.android.build.api.dsl.LibraryExtension>()
                .publishing.singleVariant("debug")
            module.tasks.withType<GenerateModuleMetadata>().configureEach { enabled = false }
            module.afterEvaluate {
                extensions.configure<PublishingExtension> {
                    publications.create<MavenPublication>("pilot") { from(components["debug"]) }
                }
            }
        }
        artifacts.configure {
            dependsOn("${module.path}:bundleDebugAar", "${module.path}:generatePomFileForPilotPublication")
        }
    }
}

// A local release repository for consumers outside this Gradle build.
if (providers.gradleProperty("DA_ONLINE").orNull == "true") {
    val releaseVersion = "1.0.0-online-rc1"
    val repository = layout.buildDirectory.dir("online-repository")
    val assembleOnline = tasks.register("onlineRepository") {
        dependsOn(gradle.includedBuild("protocol").task(":onlineRuntimeRepository"))
    }
    for (module in listOf(project(":core:native-platform"), project(":online-sdk"))) {
        module.group = "com.detectany"
        module.version = releaseVersion
        module.pluginManager.withPlugin("com.android.library") {
            module.pluginManager.apply("maven-publish")
            module.extensions.getByType<com.android.build.api.dsl.LibraryExtension>().publishing.singleVariant("release")
            module.tasks.withType<GenerateModuleMetadata>().configureEach { enabled = false }
            module.afterEvaluate {
                extensions.configure<PublishingExtension> {
                    publications.create<MavenPublication>("online") { from(components["release"]) }
                    repositories.maven { name = "candidate"; url = repository.get().asFile.toURI() }
                }
            }
        }
        assembleOnline.configure { dependsOn("${module.path}:publishOnlinePublicationToCandidateRepository") }
    }
}
