import groovy.json.JsonSlurper
import java.security.MessageDigest

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

// Extract only the reviewed L1 inputs. Never package the full signature database or its rules.
val sourceDb = rootProject.file("data/signature/src/main/resources/com/detectany/signatures/bundled.json")
val generatedTable = layout.buildDirectory.dir("generated/quick")
val quickTable by tasks.registering {
    inputs.file(sourceDb)
    outputs.dir(generatedTable)
    doLast {
        val db = JsonSlurper().parse(sourceDb) as Map<*, *>
        check(db["version"] == 26)
        fun rows(name: String) = (db[name] as List<*>).map { it as Map<*, *> }
        val paths = rows("paths").takeLast(4).map { it["path"] as String }
        val targets = rows("properties").filterNot { (it["keyPrefix"] as String).startsWith("init.svc.") }
        val keys = listOf("ro.boot.verifiedbootstate") + targets.map { it["keyPrefix"] as String } + listOf(
            "ro.build.fingerprint", "ro.bootimage.build.fingerprint",
            "ro.build.version.incremental", "ro.vendor.build.version.incremental",
            "ro.build.tags", "ro.bootimage.build.tags",
            "ro.product.model", "ro.vendor.product.model",
            "ro.product.device", "ro.vendor.product.device",
            "ro.product.brand", "ro.vendor.product.brand")
        val condition = targets.mapNotNull { it["valueContains"] as String? }.single()
        val table = paths + keys + condition
        val digest = MessageDigest.getInstance("SHA-256").digest(table.joinToString("\u0000").toByteArray())
        check(digest.joinToString("") { "%02x".format(it) } ==
            "e6022687827398e2e615e0a294424f495307c4767e55c7ca78176caad699ffda")
        val out = generatedTable.get().file("com/detectany/online/QuickTable.java").asFile
        out.parentFile.mkdirs()
        out.writeText("package com.detectany.online;\nfinal class QuickTable {\n" +
            "    static String[] inputs() { return new String[]{" +
            table.joinToString(",") { "\"${it}\"" } + "}; }\n}\n")
    }
}

android {
    namespace = "com.detectany.online"
    compileSdk = 35
    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }
    providers.gradleProperty("DA_TLS_TEST_RES").orNull?.let { testResources ->
        sourceSets.getByName("androidTest") {
            manifest.srcFile("../shark-transport/src/tlsDevice/AndroidManifest.xml")
            res.srcDirs("../shark-transport/src/tlsDevice/res", testResources)
            java.srcDirs("src/tlsDevice/java", "../protocol/wire/src/onlineTest/java")
        }
    }
    sourceSets.getByName("main").java.srcDirs("src/full/java", "../collector-sdk/src/quick/kotlin",
        "../shark-transport/src/online/java", generatedTable)
    sourceSets.getByName("test").java.srcDir("../protocol/wire/src/onlineTest/java")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildTypes.getByName("release") {
        isMinifyEnabled = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "consumer-rules.pro")
    }
}
tasks.named("preBuild") { dependsOn(quickTable) }

dependencies {
    implementation(libs.pilot.collector.runtime)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(project(":core:native-platform"))
    testImplementation(libs.junit)
    testImplementation(project(":core:model"))
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}

// Explicit host-only integration. The APK and production classpaths never resolve a server module.
providers.gradleProperty("DA_SHARK_TEST_DIR").orNull?.let { directory ->
    val fixture = tasks.register<Sync>("onlineFullFixture") {
        from("../protocol/session-host/src/test/java") {
            include("com/detectany/fixture/SyntheticFullSamples.java")
        }
        into(layout.buildDirectory.dir("generated/onlineFullFixture"))
    }
    tasks.named("preBuild") { dependsOn(fixture) }
    android.sourceSets.getByName("test").java.srcDirs("src/loopback/java",
        layout.buildDirectory.dir("generated/onlineFullFixture"),
        rootProject.file("$directory/evaluation-service/src/testFixtures/java"))
    dependencies {
        for (module in listOf("engine-model", "admission", "strategy-engine", "formatter-engine",
                "evaluation-service", "session-host", "http-service")) {
            val jar = rootProject.file("$directory/$module/build/libs/$module-${libs.versions.pilot.get()}.jar")
            check(jar.isFile) { "Build Shark first" }
            testImplementation(files(jar))
        }
    }
}
