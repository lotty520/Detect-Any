plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val repo = rootProject.file("../..")
val bridge = tasks.register<Sync>("plainSmapsBridge") {
    from(repo.resolve("core/native-platform/src/pilot/kotlin"))
    include("**/ObservedSmaps.kt")
    into(layout.buildDirectory.dir("generated/plainSmaps"))
}

android {
    namespace = "com.detectany.plain"
    compileSdk = 35
    ndkVersion = "25.2.9519653"
    defaultConfig {
        minSdk = 24
        targetSdk = 35
        ndk.abiFilters += listOf("arm64-v8a", "armeabi-v7a")
    }
    externalNativeBuild.cmake {
        path = file("../device/src/full/CMakeLists.txt")
        version = "3.22.1"
    }
    buildTypes.getByName("release") {
        isDebuggable = false
        signingConfig = signingConfigs.getByName("debug")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    sourceSets.getByName("main") {
        for (path in listOf("collector-sdk/src/main/kotlin", "collector-sdk/src/quick/kotlin",
            "collector-sdk/src/online/kotlin", "collector-sdk/src/coverage/kotlin",
            "data/signature/src/fixtures/kotlin", "online-sdk/src/full/java"))
            java.srcDir(repo.resolve(path))
        java.srcDir(layout.buildDirectory.dir("generated/plainSmaps"))
        assets.srcDir(repo.resolve("data/signature/src/main/resources/com/detectany/signatures"))
        res.srcDirs(repo.resolve("shark-transport/src/tlsDevice/res"),
            providers.gradleProperty("DA_PLAIN_TLS_RES").get())
    }
}
tasks.named("preBuild") { dependsOn(bridge) }

dependencies {
    implementation("com.detectany:online-sdk:1.0.0-online-rc3")
    implementation("com.detectany:wire:1.0.0-pilot")
    implementation("com.detectany:collector-runtime:1.0.0-pilot")
    implementation("com.detectany:native-platform:1.0.0-online-rc3")
}

tasks.register("plainDependencies") {
    doLast {
        val dependencies = configurations.getByName("releaseRuntimeClasspath").resolvedConfiguration.resolvedArtifacts
        check(dependencies.none { it.moduleVersion.id.group.startsWith("androidx.test") ||
            it.moduleVersion.id.group == "junit" })
    }
}
