plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.detectany.sdk"
    compileSdk = 35
    sourceSets.getByName("main").java.srcDir("src/quick/kotlin")
    sourceSets.getByName("test").java.srcDirs("../data/signature/src/fixtures/kotlin", "src/coverage/kotlin",
        "../protocol/wire/src/onlineTest/java")
    sourceSets.getByName("androidTest").java.srcDirs("../data/signature/src/fixtures/kotlin",
        "src/online/kotlin", "src/coverage/kotlin", "../online-sdk/src/full/java")
    sourceSets.getByName("androidTest").assets.srcDir("../data/signature/src/main/resources/com/detectany/signatures")
    defaultConfig {
        minSdk = 24
        targetSdk = 35
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
androidComponents.beforeVariants(androidComponents.selector().withBuildType("release")) { it.enable = false }

dependencies {
    api(libs.pilot.wire)
    implementation(libs.pilot.collector.runtime)
    implementation(project(":core:native-platform"))
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
