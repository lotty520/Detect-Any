plugins {
    id("com.android.application") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.0.21"
}

android {
    namespace = "com.detectany.example"
    compileSdk = 35
    defaultConfig { minSdk = 24; targetSdk = 35 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildTypes.getByName("release") {
        isMinifyEnabled = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"),"example.pro")
    }
}

dependencies {
    implementation("com.detectany:online-sdk:1.0.0-online-rc3")
    testImplementation("junit:junit:4.13.2")
}
