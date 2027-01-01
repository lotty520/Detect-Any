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
    implementation("com.detectany:online-sdk:" + libs.versions.online.get())
    testImplementation("junit:junit:4.13.2")
    testImplementation(libs.okhttp)
    testImplementation("com.detectany:wire:" + libs.versions.online.get())
}

val expectedVersion = libs.versions.online.get()
val checkRuntime by tasks.registering {
    val runtime = configurations.named("debugRuntimeClasspath")
    doLast {
        val chosen = runtime.get().incoming.resolutionResult.allComponents.filter {
            it.moduleVersion?.group == "com.detectany"
        }
        check(chosen.map { it.moduleVersion!!.name }.sorted() ==
            listOf("collector-runtime", "native-platform", "online-sdk", "wire"))
        check(chosen.all { it.id is org.gradle.api.artifacts.component.ModuleComponentIdentifier &&
            it.moduleVersion!!.version == expectedVersion })
    }
}
tasks.withType<Test>().configureEach {
    dependsOn(checkRuntime)
    // Keep assertion messages visible in the default CI console output.
    testLogging.exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
}
