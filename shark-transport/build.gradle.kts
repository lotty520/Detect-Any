plugins { alias(libs.plugins.android.library) }

android {
    namespace = "com.detectany.transport"
    compileSdk = 35
    sourceSets.getByName("test").java.srcDir("src/online/java")
    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    providers.gradleProperty("DA_TLS_TEST_RES").orNull?.let { testResources ->
        sourceSets.getByName("androidTest") {
            manifest.srcFile("src/tlsDevice/AndroidManifest.xml")
            res.srcDirs("src/tlsDevice/res", testResources)
            java.srcDirs("src/tlsDevice/java", "../tools/pilot-binaries/quick")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    api(libs.pilot.wire)
    implementation(libs.okhttp)
    constraints {
        implementation("org.jetbrains.kotlin:kotlin-stdlib:${libs.versions.kotlin.get()}")
    }
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
}
