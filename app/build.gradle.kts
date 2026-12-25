import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.CheckedOutputStream
import java.util.zip.ZipFile
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.detectany.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.detectany.app"
        minSdk = 24
        targetSdk = 35
        versionCode = 10
        versionName = "0.7.0"

        // Supply the Base64 X.509 Ed25519 public key to verify imports. Background refresh
        // also requires an HTTPS URL for an envelope or an ordered update index.
        val daPubkey = (project.findProperty("DA_SIGNATURE_PUBKEY_B64") as String?) ?: ""
        val daUpdateUrl = (project.findProperty("DA_SIGNATURE_UPDATE_URL") as String?) ?: ""
        fun quoted(v: String) = "\"" + v.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
        buildConfigField("String", "DA_SIGNATURE_PUBKEY_B64", quoted(daPubkey))
        buildConfigField("String", "DA_SIGNATURE_UPDATE_URL", quoted(daUpdateUrl))

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }

    // The in-app picker must also work offline after a bundle install.
    bundle {
        language { enableSplit = false }
    }

    buildTypes {
        debug {
            val marker = providers.gradleProperty("DA_RI_BUILD").orNull.orEmpty()
            require(marker.isEmpty() || marker.matches(Regex("RI[A-Z0-9]{6,14}")))
            buildConfigField("String", "RI_BUILD", "\"" + marker + "\"")
        }
        release {
            // Read release signing credentials from DA_KEYSTORE, DA_KEYSTORE_PASSWORD, DA_KEY_ALIAS
            // and DA_KEY_PASSWORD via Gradle properties. Allow unsigned builds without credentials.
            // Recheck grading and self-protection whenever the R8 rules change.
            isMinifyEnabled = true
            // Load the project R8 rules when shrinking the app.
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = if (project.hasProperty("DA_KEYSTORE")) {
                signingConfigs.create("release") {
                    storeFile = file(project.property("DA_KEYSTORE") as String)
                    storePassword = project.property("DA_KEYSTORE_PASSWORD") as String
                    keyAlias = project.property("DA_KEY_ALIAS") as String
                    keyPassword = project.property("DA_KEY_PASSWORD") as String
                }
            } else {
                null // Allow unsigned builds without local credentials.
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    for (source in listOf("androidTest", "testDebug")) {
        sourceSets.getByName(source).java.srcDir("src/review/kotlin")
    }
    sourceSets.getByName("androidTest").java.srcDir("../core/runtime-identity/src/fixtures/kotlin")
    sourceSets.getByName("testDebug").java.srcDir("../core/runtime-identity/src/fixtures/kotlin")

    buildFeatures {
        compose = true
        buildConfig = true
    }

    lint {
        // Include library errors in the app lint gate.
        checkDependencies = true
    }
}

// Only local debug builds consume this optional input. Keep the generator off the app classpath.
abstract class GenerateLocalAppLists : JavaExec() {
    @get:OutputFile abstract val manifestFile: RegularFileProperty
    @get:OutputDirectory abstract val assetsDir: DirectoryProperty
}

val localListsFile = rootProject.layout.projectDirectory.file("local/risk-apps.json")
val localListsEnabled = providers.gradleProperty("DA_LOCAL_APP_LISTS").orNull?.toBooleanStrict() ?: true
if (localListsEnabled && localListsFile.asFile.isFile) {
    val generator = configurations.create("localAppListGenerator") {
        isCanBeConsumed = false
        attributes {
            attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
            attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
        }
    }
    dependencies.add(generator.name, project(":tools:sigdb"))
    androidComponents.onVariants(androidComponents.selector().withBuildType("debug")) { variant ->
        val task = tasks.register<GenerateLocalAppLists>("generateLocalAppLists") {
            classpath = generator
            mainClass.set("com.detectany.tools.sigdb.LocalAppAssets")
            inputs.file(localListsFile)
            // AGP assigns the output paths when it wires the variant sources.
            args(localListsFile.asFile)
            doFirst { args(manifestFile.get().asFile, assetsDir.get().asFile) }
        }
        variant.sources.manifests.addGeneratedManifestFile(task, GenerateLocalAppLists::manifestFile)
        requireNotNull(variant.sources.assets).addGeneratedSourceDirectory(task, GenerateLocalAppLists::assetsDir)
    }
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

androidComponents.onVariants { variant ->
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

dependencies {
    debugImplementation(project(":core:runtime-identity"))
    // Assemble all application modules.
    implementation(project(":core:model"))
    implementation(project(":core:engine"))
    implementation(project(":core:rules"))
    implementation(project(":core:native-platform"))
    implementation(project(":collectors:fs-probe"))
    implementation(project(":collectors:properties"))
    implementation(project(":collectors:endpoints"))
    implementation(project(":collectors:app-fingerprint"))
    implementation(project(":collectors:memory-map"))
    implementation(project(":collectors:code-integrity"))
    implementation(project(":collectors:behavior-probe"))
    implementation(project(":collectors:instrument-probe"))
    implementation(project(":collectors:virtual-env"))
    implementation(project(":collectors:behavior-check"))
    implementation(project(":collectors:screen-share"))
    implementation(project(":feature:attestation"))
    implementation(project(":feature:report"))
    implementation(project(":data:signature"))
    implementation(project(":compat:platform"))
    implementation(project(":selfguard"))

    implementation(libs.androidx.activity.compose)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.uiautomator)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.icons.extended)
    implementation(libs.androidx.navigation.compose)
}

// Check ZIP and ELF alignment after packaging for devices with 16 KB pages.
fun leShort(b: ByteArray, off: Int): Int = (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)

fun leInt(b: ByteArray, off: Int): Long {
    var v = 0L
    for (i in 3 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
    return v
}

fun leLong(b: ByteArray, off: Int): Long {
    var v = 0L
    for (i in 7 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
    return v
}

/** Return PT_LOAD indices and their alignment, or no entries on parse failure. */
fun ptLoadAligns(bytes: ByteArray): List<Pair<Int, Long>> {
    if (bytes.size < 64) return emptyList()
    val is64 = bytes[4] == 2.toByte()
    val phoff = (if (is64) leLong(bytes, 32) else leInt(bytes, 28)).toInt()
    val phentsize = if (is64) leShort(bytes, 54) else leShort(bytes, 42)
    val phnum = if (is64) leShort(bytes, 56) else leShort(bytes, 44)
    if (phentsize <= 0 || phnum <= 0 || phoff <= 0 || phoff + phnum * phentsize > bytes.size) return emptyList()
    val out = mutableListOf<Pair<Int, Long>>()
    for (i in 0 until phnum) {
        val off = phoff + i * phentsize
        if (leInt(bytes, off) == 1L) { // PT_LOAD
            out += i to (if (is64) leLong(bytes, off + 48) else leInt(bytes, off + 28))
        }
    }
    return out
}

val verify16kAlignment by tasks.registering {
    group = "verification"
    description = "16KB page-alignment gate: zipalign -P 16 on APKs + PT_LOAD p_align>=16384 for all packaged .so"
    doLast {
        val sdk = android.sdkDirectory
        val zipalign = sdk.resolve("build-tools").listFiles { f -> f.isDirectory }
            ?.maxByOrNull { it.name }?.resolve("zipalign")
            ?: throw GradleException("zipalign not found under ${sdk.resolve("build-tools")}")
        if (!zipalign.canExecute()) throw GradleException("zipalign not executable: $zipalign")

        val apkRoots = listOf(
            layout.buildDirectory.dir("outputs/apk/debug"),
            layout.buildDirectory.dir("outputs/apk/release"),
            layout.buildDirectory.dir("outputs/apk/androidTest/debug"),
        )
        val apks = apkRoots.flatMap { dir ->
            dir.get().asFile.walkTopDown().filter { it.isFile && it.extension == "apk" }.toList()
        }.sortedBy { it.absolutePath }
        if (apks.isEmpty()) {
            logger.lifecycle("[16KB-GATE] No APK found. Run assemble first.")
            return@doLast
        }

        var failed = false
        for (apk in apks) {
            // Check APK entries.
            val proc = ProcessBuilder(zipalign.absolutePath, "-c", "-P", "16", "-v", "4", apk.absolutePath)
                .redirectErrorStream(true).start()
            val out = proc.inputStream.bufferedReader().readText()
            if (proc.waitFor() != 0) {
                failed = true
                logger.error("[16KB-GATE] zipalign failed: ${apk.name}")
                out.lineSequence().filter { !it.contains("OK") && it.isNotBlank() }.take(12).forEach { logger.error("    $it") }
            } else {
                logger.lifecycle("[16KB-GATE] zipalign OK: ${apk.name}")
            }

            // Check loadable segments.
            ZipFile(apk).use { zip ->
                for (e in zip.entries()) {
                    if (!e.name.endsWith(".so")) continue
                    val bytes = zip.getInputStream(e).readBytes()
                    val aligns = ptLoadAligns(bytes)
                    if (aligns.isEmpty()) {
                        logger.warn("[16KB-GATE] ${apk.name}!${e.name}: No PT_LOAD segment found (invalid or damaged ELF)")
                        continue
                    }
                    for ((idx, align) in aligns) {
                        if (align < 16384L) {
                            failed = true
                            logger.error("[16KB-GATE] ${apk.name}!${e.name} PT_LOAD[$idx] p_align=$align < 16384")
                        }
                    }
                }
            }
        }
        if (failed) throw GradleException("16 KB alignment check failed. See [16KB-GATE] above.")
        logger.lifecycle("[16KB-GATE] All ${apks.size} APKs passed the 16 KB alignment check")
    }
}

tasks.matching { it.name in setOf("packageDebug", "packageRelease", "packageDebugAndroidTest") }
    .configureEach { finalizedBy(verify16kAlignment) }
tasks.named("check") { dependsOn(verify16kAlignment) }
