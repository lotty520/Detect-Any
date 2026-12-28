import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.util.zip.ZipFile
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

val pilot = providers.gradleProperty("DA_PILOT").orNull == "true"
val appSdk = providers.gradleProperty("DA_APP_SDK").orNull?.toBooleanStrict() ?: false
require(!appSdk || pilot) { "DA_APP_SDK requires DA_PILOT=true" }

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
            if (appSdk) {
                // M4: only the offline debug route needs these frozen inputs. The signature
                // module still validates the whole resource before packaging its jar.
                val source = rootProject.layout.projectDirectory.file(
                    "data/signature/src/main/resources/com/detectany/signatures/bundled.json")
                val db = JsonSlurper().parseText(providers.fileContents(source).asText.get()) as Map<*, *>
                check(db["version"] == 26)
                fun rows(name: String) = (db[name] as List<*>).map { it as Map<*, *> }
                val paths = rows("paths").takeLast(4).map { it["path"] as String }
                val targets = rows("properties").filterNot { (it["keyPrefix"] as String).startsWith("init.svc.") }
                val keys = targets.map { it["keyPrefix"] as String }
                val condition = targets.mapNotNull { it["valueContains"] as String? }.single()
                check(paths.size == 4 && keys.size == 4)
                check((paths + keys + condition).all { s -> s.length in 1..1024 && s.all { it.code in 32..126 } })
                buildConfigField("String", "L1_PATHS", JsonOutput.toJson(paths.joinToString("\n")))
                buildConfigField("String", "L1_TARGETS", JsonOutput.toJson(keys.joinToString("\n")))
                buildConfigField("String", "L1_CONDITION", JsonOutput.toJson(condition))
            }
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
    sourceSets.getByName("release").java.srcDir("src/localScan/kotlin")
    if (appSdk) {
        for (source in listOf("testDebug", "androidTest")) {
            sourceSets.getByName(source).java.srcDir("src/sdkTiming/kotlin")
        }
        sourceSets.getByName("testDebug").java.srcDir("src/sdkTimingTest/kotlin")
        sourceSets.getByName("debug").res.srcDir("src/sdkScan/res")
        sourceSets.getByName("debug").java.srcDirs("src/sdkScan/kotlin", "src/pilotTables/kotlin",
            "../data/signature/src/fixtures/kotlin")
        sourceSets.getByName("androidTest").java.srcDir("src/sdkScanDevice/kotlin")
    } else {
        sourceSets.getByName("debug").java.srcDir("src/localScan/kotlin")
    }
    if (pilot && !appSdk) {
        for (source in listOf("testDebug", "androidTest")) {
            sourceSets.getByName(source).java.srcDirs("src/pilot/kotlin", "src/pilotTables/kotlin")
            // White-box comparison needs internal projections. The Java sample consumes the library.
            sourceSets.getByName(source).java.srcDirs("../collector-sdk/src/main/kotlin", "../collector-sdk/src/quick/kotlin")
            sourceSets.getByName(source).java.srcDir("../data/signature/src/fixtures/kotlin")
        }
        sourceSets.getByName("testDebug").java.srcDir("src/pilotHost/kotlin")
        sourceSets.getByName("androidTest").java.srcDir("src/pilotDevice/kotlin")
        sourceSets.getByName("androidTest").java.srcDir("../protocol/wire/src/sharedTest/java")
    }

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
if (!appSdk && localListsEnabled && localListsFile.asFile.isFile) {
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
    if (appSdk) {
        debugImplementation(project(":collector-sdk"))
    } else if (pilot) {
        // Desktop JVM integration test only. Never put a Java 17 host in either APK.
        val pilotVersion = libs.versions.pilot.get()
        add("testDebugImplementation", "com.detectany:session-host:$pilotVersion")
        for (module in listOf("admission", "strategy-engine", "formatter-engine", "collector-runtime")) {
            for (scope in listOf("testDebugImplementation", "androidTestImplementation")) {
                add(scope, "com.detectany:$module:$pilotVersion")
            }
        }
    }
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
