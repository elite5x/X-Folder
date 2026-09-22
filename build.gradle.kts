// ══════════════════════════════════════════════════════════════════
//  X FOLDER — build.gradle.kts (Project Root)
//
//  Yapılandırma: klasik KGP yığını (AGP 9 dahili-Kotlin KAPALI —
//  bkz. gradle.properties) + KSP (kapt tamamen kaldırıldı).
// ══════════════════════════════════════════════════════════════════

// KGP sürümünü AGP'nin gömülü 2.2.10'undan 2.2.20'ye çek (AGP 9 göç-rehberi:
// "Upgrade to a higher KGP version" → buildscript classpath). Sürüm,
// gradle/libs.versions.toml içindeki `kotlin` ile AYNI OLMALIDIR ve Hilt
// 2.59.2'nin derlendiği Kotlin sürümüdür.
buildscript {
    dependencies {
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.20")
    }
}

plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.ksp) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.hilt.android) apply false
}
