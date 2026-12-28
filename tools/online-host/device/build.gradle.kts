plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

val localTier = providers.gradleProperty("DA_LOCAL_TIER").orNull
val audit = providers.gradleProperty("DA_RISK_AUDIT").orNull == "true"
require(!audit || localTier == "L2")
require(localTier in listOf(null, "L1", "L2"))
val rollback = providers.gradleProperty("DA_ROLLBACK_RC2").orNull == "true"
require(!rollback || localTier == null) { "RC2 is synthetic-only" }
val candidate = if (rollback) "rc2" else "rc3"

// Standalone device harness. Only the test APK receives the ephemeral loopback trust anchor.
android {
    namespace = "com.detectany.candidate"
    compileSdk = 35
    kotlinOptions { jvmTarget = "17" }
    testBuildType = "release"
    if (localTier == "L2") {
        ndkVersion = "25.2.9519653"
        defaultConfig.ndk.abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        externalNativeBuild.cmake {
            path = file("src/full/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    defaultConfig {
        minSdk = 24
        targetSdk = 35
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets.getByName("androidTest") {
        val repo = rootProject.file("../..")
        manifest.srcFile(if (audit) file("src/audit/AndroidManifest.xml")
            else repo.resolve("shark-transport/src/tlsDevice/AndroidManifest.xml"))
        res.srcDirs(repo.resolve("shark-transport/src/tlsDevice/res"),
            providers.gradleProperty("DA_CANDIDATE_TLS_RES").get())
        if (localTier != null) java.setSrcDirs(listOf("src/shared/java"))
        when (localTier) {
            "L1" -> java.srcDir("src/local/java")
            "L2" -> {
                java.srcDir(if (audit) "src/audit/java" else "src/full/java")
                for (path in listOf("collector-sdk/src/main/kotlin", "collector-sdk/src/quick/kotlin",
                    "collector-sdk/src/online/kotlin", "collector-sdk/src/coverage/kotlin",
                    "data/signature/src/fixtures/kotlin", "online-sdk/src/full/java"))
                    java.srcDir(repo.resolve(path))
                val bridge = tasks.register<Sync>("localSmapsBridge") {
                    from(repo.resolve("core/native-platform/src/pilot/kotlin"))
                    include("**/ObservedSmaps.kt")
                    into(layout.buildDirectory.dir("generated/localSmaps"))
                }
                java.srcDir(layout.buildDirectory.dir("generated/localSmaps"))
                tasks.named("preBuild") { dependsOn(bridge) }
                assets.srcDir(repo.resolve("data/signature/src/main/resources/com/detectany/signatures"))
            }
            else -> {
                java.srcDir(repo.resolve("protocol/wire/src/onlineTest/java"))
                java.srcDir("src/$candidate/java")
            }
        }
    }
}

dependencies {
    androidTestImplementation("com.detectany:online-sdk:1.0.0-online-$candidate")
    androidTestImplementation("com.detectany:wire:1.0.0-pilot")
    if (localTier == "L2") {
        androidTestImplementation("com.detectany:collector-runtime:1.0.0-pilot")
        androidTestImplementation("com.detectany:native-platform:1.0.0-online-rc3")
    }
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
}
