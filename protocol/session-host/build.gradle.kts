plugins { `java-library` }

dependencies {
    api(project(":evaluation-service"))
    testImplementation(project(":collector-runtime"))
}
