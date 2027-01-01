import groovy.json.JsonSlurper
import java.security.MessageDigest

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

// Generate fixed platform inputs. Never package the full signature database or its rules.
val sourceDb = file("observation-inputs.json")
val generatedTable = layout.buildDirectory.dir("generated/observationInputs")
val generateReadInputs by tasks.registering {
    inputs.file(sourceDb)
    outputs.dir(generatedTable)
    doLast {
        val db = JsonSlurper().parse(sourceDb) as Map<*, *>
        check(db.keys == setOf("paths", "nativeInputs"))
        fun rows(name: String) = (db[name] as List<*>).map { it as Map<*, *> }
        val files = rows("paths")
        check(files.all { it.keys == setOf("path","firstTier") && it["firstTier"] in listOf(1,2) &&
            (it["path"] as String).matches(Regex("/[a-zA-Z0-9._/-]+")) })
        val all = files.map { it["path"] as String }
        val paths = files.filter { it["firstTier"] == 1 }.map { it["path"] as String }
        check(all.size == 33 && all.toSet().size == 33 && paths.size == 4)
        val manifest = files.joinToString("\u0000") { it["firstTier"].toString() + " " + it["path"] }
        check(MessageDigest.getInstance("SHA-256").digest(manifest.toByteArray())
            .joinToString("") { "%02x".format(it) } ==
            "0f93dad808b3d89f6776f09db7cf58695bcd321b1940ac4878227c2b51916e3e")
        val pathSource = generatedTable.get().file("com/detectany/online/PathInputs.java").asFile
        pathSource.parentFile.mkdirs()
        fun literal(values: List<String>) = values.joinToString(",") { "\"$it\"" }
        pathSource.writeText("""
            package com.detectany.online;
            final class PathInputs {
                static String[] read(boolean quick) {
                    return quick ? new String[]{${literal(paths)}} : new String[]{${literal(all)}};
                }
            }
        """.trimIndent())
        val fixed = (db["nativeInputs"] as List<*>).map { it as String }
        check(fixed.size == 5)
        check(MessageDigest.getInstance("SHA-256").digest(fixed.joinToString("\u0000").toByteArray())
            .joinToString("") { "%02x".format(it) } ==
            "a415a8ff399b5d1945626c14c46a61ad5bf5aa052f4f284c6ca34ce8cc1e3ed1")
        val nativeInputs = generatedTable.get().file("com/detectany/online/NativeInputs.java").asFile
        nativeInputs.writeText("""
            package com.detectany.online;
            final class NativeInputs {
                static final long FIRST = ${fixed[0].toLong(16)}L, SECOND = ${fixed[1].toLong(16)}L;
                static final long COMMAND = ${fixed[2].toLong(16)}L, OPTION = ${fixed[3].toLong(16)}L;
                static final String ARGUMENT = ${literal(fixed.takeLast(1))};
            }
        """.trimIndent())
        val keys = listOf("ro.boot.verifiedbootstate",
            "ro.dalvik.vm.native.bridge", "ro.zygisk.denylists", "ro.magisk.version", "kcmdline.loaded",
            "ro.build.fingerprint", "ro.bootimage.build.fingerprint",
            "ro.build.version.incremental", "ro.vendor.build.version.incremental",
            "ro.build.tags", "ro.bootimage.build.tags",
            "ro.product.model", "ro.vendor.product.model",
            "ro.product.device", "ro.vendor.product.device",
            "ro.product.brand", "ro.vendor.product.brand")
        check(keys.distinct().size == 17)
        check(MessageDigest.getInstance("SHA-256").digest(keys.joinToString("\u0000").toByteArray())
            .joinToString("") { "%02x".format(it) } ==
            "d5f34bc95a7a664c91b8e72dc6e40f51ab56c811a0043d780b58eb2a13de5734")
        val names = generatedTable.get().file("com/detectany/online/PropertyInputs.java").asFile
        names.writeText("""
            package com.detectany.online;
            final class PropertyInputs {
                static String[] names() { return new String[]{${literal(keys)}}; }
            }
        """.trimIndent())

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
    sourceSets.getByName("main").java.srcDirs("../shark-transport/src/online/java", generatedTable)
    sourceSets.getByName("test").java.srcDirs("../shark-transport/src/test/java/com/detectany/online")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
        freeCompilerArgs += "-Xstring-concat=inline"
    }
    // The consuming application shrinks the combined client once with consumer-rules.pro.
}
tasks.named("preBuild") { dependsOn(generateReadInputs) }

dependencies {
    implementation(libs.online.collector.runtime)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(project(":core:native-platform"))
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
