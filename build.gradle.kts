// ══════════════════════════════════════════════════════════════════
//  X FOLDER — build.gradle.kts (Project Root)
//
//  AGP 9 dahili-Kotlin göçü:
//   - org.jetbrains.kotlin.android KALDIRILDI (AGP 9 dahili sunar).
//   - org.jetbrains.kotlin.kapt → com.android.legacy-kapt (AGP sürümüyle).
//   - KGP sürümü: AGP 9'un gömülü 2.2.10'u yerine 2.4.20 (buildscript
//     classpath; Compose-Compiler eklentisiyle aynı hiza).
// ══════════════════════════════════════════════════════════════════

// KGP yükseltme (AGP 9 göç-rehberi: "Upgrade to a higher KGP version").
// Sürüm, gradle/libs.versions.toml içindeki `kotlin` ile AYNI OLMALIDIR.
buildscript {
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.20")
    }
}

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.legacy.kapt) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.hilt.android) apply false
}
