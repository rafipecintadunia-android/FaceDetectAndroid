plugins {
    id("camerak.kmp-library")
    alias(libs.plugins.compose.multiplatform)
    alias(libs.plugins.compose.compiler)
    id("camerak.publish")
}

kotlin {
    // Android and desktop share one ZXing ...
    @OptIn(org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi::class)
    applyDefaultHierarchyTemplate {
        common {
            group("jvm") {
                withAndroidTarget()
                withJvm()
            }
        }
    }
    // TODO: lengkapi sisa isi build.gradle.kts sesuai screenshot lanjutan
}
