plugins { `java-library` }

dependencies {
    api(project(":wire"))
    // AndroidFullEvaluation.profile exposes FullBatch.Profile in the public host API.
    api(project(":engine-model"))
    implementation(project(":admission"))
    implementation(project(":strategy-engine"))
    implementation(project(":formatter-engine"))
}
