plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.detectany.core.nativeplatform"
    if (providers.gradleProperty("DA_PILOT").orNull == "true") {
        sourceSets.getByName("debug").java.srcDir("src/pilot/kotlin")
    }
    val online = providers.gradleProperty("DA_ONLINE").orNull == "true"
    if (online) {
        sourceSets.getByName("release").java.srcDir("src/online/kotlin")
        sourceSets.getByName("debug").java.srcDir("src/online/kotlin")
    }
    compileSdk = 35

    defaultConfig {
        minSdk = 24

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            // Support both older 32-bit ARM devices and current 64-bit devices.
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }

        externalNativeBuild {
            cmake {
                // Statically link the C++ runtime into the shared library.
                arguments += listOf("-DANDROID_STL=c++_static")
                arguments += "-DDA_ONLINE=" + if (online) "ON" else "OFF"
                arguments += "-DDA_PILOT=" + if (providers.gradleProperty("DA_PILOT").orNull == "true") "ON" else "OFF"
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    ndkVersion = "25.2.9519653"

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    testImplementation(kotlin("test"))
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
