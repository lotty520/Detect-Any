import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

application {
    mainClass.set("com.detectany.tools.sigdb.MainKt")
}

// 相对路径（缺省的 db/、payload、密钥）按仓库根解析——JavaExec 缺省的工作目录是模块目录，
// 不设的话 db/sigdb-vNN.json 会落进 tools/sigdb/db/（2026-12-15 首次发布时实测）
tasks.named<org.gradle.api.tasks.JavaExec>("run") {
    workingDir = rootDir
}

dependencies {
    // 信封编码、验签、合并、索引规划全部复用应用侧实现——字节兼容由构造保证
    implementation(project(":data:signature"))
    implementation(libs.bouncycastle)
    implementation(libs.kotlinx.serialization.json)
    testImplementation(kotlin("test"))
}
