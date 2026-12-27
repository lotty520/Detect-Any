plugins { application }

repositories {
    exclusiveContent {
        forRepository { maven { url = uri("../java17") } }
        filter { includeGroup("com.detectany") }
    }
    mavenCentral()
}

dependencies {
    implementation("com.detectany:session-host:1.0.0-pilot")
    if (file("src/main/java/com/detectany/demo/HttpHost.java").isFile) {
        implementation(files("../archives/shark-http-service.jar"))
    }
}

tasks.compileJava { options.release.set(17) }
application { mainClass.set("com.detectany.demo.OfflineHost") }
