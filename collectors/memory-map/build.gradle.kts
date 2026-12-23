plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.detectany.collectors.memmap"
    compileSdk = 35
    defaultConfig { minSdk = 24 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    api(project(":core:model"))
    api(project(":core:native-platform"))
    implementation(project(":compat:platform"))
    implementation(project(":core:rules"))
    implementation(project(":data:signature"))
    debugImplementation(project(":core:runtime-identity"))
    testImplementation(kotlin("test"))
}
