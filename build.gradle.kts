// ══════════════════════════════════════════════════════════════════
//  X FOLDER — build.gradle.kts (Project Root)
//
//  Yapılandırma: klasik KGP yığını (AGP 9 dahili-Kotlin KAPALI —
//  bkz. gradle.properties). KGP sürümü eklenti olarak ilan edilir;
//  buildscript-classpath yamasına gerek yoktur.
// ══════════════════════════════════════════════════════════════════
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.kapt) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.hilt.android) apply false
}
