plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

// Opt in only for the dedicated, self-targeted instrumentation APK.
val gadgetTest = providers.gradleProperty("DA_GADGET_TEST").orNull == "true"

android {
    namespace = "com.detectany.collectors.instrumentprobe"
    compileSdk = 35
    defaultConfig { minSdk = 24 }
    if (gadgetTest) {
        defaultConfig.testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        testOptions { targetSdk = 35 }
        sourceSets.getByName("androidTest") {
            manifest.srcFile("src/gadgetTest/AndroidManifest.xml")
            java.srcDir("src/gadgetTest/kotlin")
            assets.srcDirs("src/gadgetTest/assets", layout.buildDirectory.dir("gadget-test-assets"))
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    api(project(":core:model"))
    implementation(project(":core:native-platform"))
    implementation(project(":compat:platform"))
    testImplementation(kotlin("test"))
    if (gadgetTest) {
        androidTestImplementation(libs.junit)
        androidTestImplementation(libs.androidx.test.runner)
        androidTestImplementation(project(":feature:report"))
    }
}
