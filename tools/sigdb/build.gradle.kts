import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

application {
    mainClass.set("com.detectany.tools.sigdb.MainKt")
}

// Resolve relative paths from the repository root for consistent CLI behavior.
tasks.named<org.gradle.api.tasks.JavaExec>("run") {
    workingDir = rootDir
}

dependencies {
    // Reuse the application codecs, verification, merge and index logic.
    implementation(project(":data:signature"))
    implementation(libs.bouncycastle)
    implementation(libs.kotlinx.serialization.json)
    testImplementation(kotlin("test"))
}
