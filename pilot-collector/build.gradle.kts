plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.detectany.pilot.collector"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.detectany.pilot.collector"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        minSdk = 24
        targetSdk = 35
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
    }
    // Only the instrumentation harness supplies the public local input to the Java host.
    sourceSets.getByName("androidTest").java.srcDir("../data/signature/src/fixtures/kotlin")
    sourceSets.getByName("androidTest").assets.srcDir("../data/signature/src/main/resources/com/detectany/signatures")
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
androidComponents.beforeVariants(androidComponents.selector().withBuildType("release")) { it.enable = false }

dependencies {
    if (findProject(":collector-sdk") != null) {
        implementation(project(":collector-sdk"))
    } else {
        // Isolated binary consumer. The producer projects are absent from its settings.
        implementation("com.detectany:collector-sdk:${libs.versions.pilot.get()}")
        testImplementation(libs.junit)
        if (file("src/test/java/com/detectany/demo/TlsSessionTest.java").isFile) {
            testImplementation(files("../archives/shark-transport.aar"))
            testImplementation(libs.okhttp)
        }
    }
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
