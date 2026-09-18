// ══════════════════════════════════════════════════════════════════
//  X FOLDER — app/build.gradle.kts
//  Target Build: /system/priv-app/XFolder/XFolder.apk
//
//  ⚠️  PLATFORM SIGNING:
//  Bu APK'nın android.uid.system yetkisiyle çalışabilmesi için
//  AOSP platform anahtarıyla (platform.x509.pem / platform.pk8)
//  imzalanması ZORUNLUDUR. Aksi hâlde PackageManager kurulumu reddeder.
//
//  İmzalama komutu (platform key ile):
//  apksigner sign --key platform.pk8 --cert platform.x509.pem \
//               --out XFolder-signed.apk app/build/outputs/apk/release/app-release-unsigned.apk
// ══════════════════════════════════════════════════════════════════
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.kapt)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.hilt.android)
}

android {
    namespace   = "com.xfolder.secure"
    // Compose-BOM 2026.06.01 + Hilt 2.60 AAR zeminleri (36 yetmedi) → 37.
    // targetSdk 34'te kalır (çalışma-zamanı davranışı değişmez).
    compileSdk  = 37
    // X-Vault Modül 1: libxvault (C++20 NDK çekirdeği) için sabit NDK.
    ndkVersion  = "26.1.10909125"

    defaultConfig {
        applicationId   = "com.xfolder.secure"
        minSdk          = 26  // Android 8.0+ (StrongBox API min gereksinimi)
        targetSdk       = 34
        versionCode     = 1
        versionName     = "1.0.0"

        // ── X-Vault Modül 1: Native çekirdek (libxvault) ──────────
        // BoringSSL'siz derleme: ./gradlew assembleRelease -PxvaultBoringSsl=false
        val boringSsl = (project.findProperty("xvaultBoringSsl") as? String)?.toBooleanStrictOrNull() ?: true
        // ── X-Vault Modül 4: APK imzalayan-pin (64-hex; herkese-açık bilgi).
        // Pin-çıkarma: docs/MODULE_ANTI_TAMPER.md ("İmzalayan-pini üretimi").
        // Örn: ./gradlew assembleRelease -PxvaultSignerPin=<64-hex>
        // Verilmezse derleme UNPINNED olur (degraded-bulgu; fail-open DEĞİL).
        val signerPin = ((project.findProperty("xvaultSignerPin") as? String)?.trim()).orEmpty()
        externalNativeBuild {
            cmake {
                cppFlags += listOf("-std=c++20")
                arguments += listOf(
                    "-DANDROID_STL=c++_shared",
                    "-DXVAULT_USE_BORINGSSL=${if (boringSsl) "ON" else "OFF"}",
                    "-DXV_APK_SIGNER_SHA256=$signerPin",
                )
            }
        }

        // Room + SQLCipher için schema export
        javaCompileOptions {
            annotationProcessorOptions {
                arguments["room.schemaLocation"]   = "$projectDir/schemas"
                arguments["room.incremental"]      = "true"
                arguments["room.expandProjection"] = "true"
            }
        }

        // Native kütüphaneler (SQLCipher'ın .so dosyaları için)
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    // ─────────────────────────────────────────────
    //  BUILD TYPES
    // ─────────────────────────────────────────────
    buildTypes {
        debug {
            isDebuggable    = true
            isMinifyEnabled = false
            // X-Vault OTA: debug derlemesine TEST güven-anchor'ı gömülür
            // (enstrümantasyon testleri için; release'de YOK).
            externalNativeBuild {
                cmake {
                    arguments += listOf("-DXV_OTA_ENABLE_TEST_KEY=1")
                }
            }
            // Debug'da imzalama gerekmez (platform keystore üzerinde test yapıyorsan)
            buildConfigField("boolean", "IS_SYSTEM_APP", "true")
            buildConfigField("String", "DB_SCHEMA_VERSION", "\"1\"")
        }

        release {
            isDebuggable    = false
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // ⚠️ Platform key ile harici imzalama yapılacak (apksigner)
            // Burada signingConfig KASITLI OLARAK boş bırakıldı.
            buildConfigField("boolean", "IS_SYSTEM_APP", "true")
            buildConfigField("String", "DB_SCHEMA_VERSION", "\"1\"")
        }
    }

    // ─────────────────────────────────────────────
    //  COMPILE OPTIONS
    // ─────────────────────────────────────────────
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        viewBinding    = true
        buildConfig    = true
        // X-Vault Desktop/GUI: Jetpack Compose pencere yöneticisi.
        compose        = true
    }

    // KGP 2.x: composeOptions KALDIRILDI — Compose-Compiler-Gradle eklentisi
    // (org.jetbrains.kotlin.plugin.compose) derleyici-sürümünü KGP'den alır.

    // ─────────────────────────────────────────────
    //  PACKAGING: SQLCipher .so çakışmalarını önle
    // ─────────────────────────────────────────────
    packaging {
        resources {
            excludes += listOf(
                "META-INF/LICENSE.md",
                "META-INF/LICENSE-notice.md",
                "META-INF/NOTICE.md"
            )
        }
        // SQLCipher native kütüphanelerini dahil et
        jniLibs {
            keepDebugSymbols += listOf("**/*.so")
            // AGP 9: manifestteki `android:extractNativeLibs="true"` YASAK →
            // aynı davranış burada bildirilir (legacy paketleme = .so çıkarılır).
            useLegacyPackaging = true
        }
    }
}

// KGP 2.x: kotlinOptions KALDIRILDI → üst-seviye compilerOptions kullanılır.
// (NOT: bu blok `android {}` DIŞINDA olmalı — KGP eklenti-uzantısıdır.)
kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        freeCompilerArgs.add("-opt-in=kotlinx.coroutines.ExperimentalCoroutinesApi")
        freeCompilerArgs.add("-opt-in=kotlinx.coroutines.FlowPreview")
    }
}

// ══════════════════════════════════════════════════════════════════
//  DEPENDENCIES
// ══════════════════════════════════════════════════════════════════
dependencies {
    // ─── AndroidX Core ────────────────────────────────────────────
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.material)
    implementation(libs.androidx.constraintlayout)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.fragment.ktx)

    // ─── Lifecycle ────────────────────────────────────────────────
    implementation(libs.androidx.lifecycle.viewmodel)
    implementation(libs.androidx.lifecycle.runtime)
    implementation(libs.androidx.lifecycle.service)  // LifecycleService için
    implementation(libs.androidx.work.runtime)

    // ─── DI — Hilt ────────────────────────────────────────────────
    implementation(libs.hilt.android)
    kapt(libs.hilt.compiler)

    // ─────────────────────────────────────────────
    //  DATABASE — SQLCipher + Room
    //  SQLCipher: AES-256 CBC şifrelemeli SQLite fork'u.
    //  Room: Compile-time doğrulamalı ORM katmanı.
    //  Entegrasyon: Room'un SupportSQLiteOpenHelper'ı,
    //  SQLCipher'ın SupportFactory'si ile override edilir.
    // ─────────────────────────────────────────────
    implementation(libs.sqlcipher)
    implementation(libs.androidx.sqlite)
    implementation(libs.room.runtime)
    implementation(libs.room.ktx)
    kapt(libs.room.compiler)

    // ─────────────────────────────────────────────
    //  GÜVENLİK — Biometric + Crypto + Tink
    //  biometric-ktx: Parmak izi + yüz tanıma + cihaz kimlik bilgisi
    //  security-crypto: EncryptedSharedPreferences + EncryptedFile
    //  tink-android: Google'ın üst düzey şifreleme kütüphanesi
    //                (AES-GCM ile TEE/StrongBox-backed key kullanımı)
    // ─────────────────────────────────────────────
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.security.crypto)
    implementation(libs.tink.android)

    // ─── Coroutines ───────────────────────────────────────────────
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.coroutines.core)

    // ─── Jetpack Compose (X-Vault Desktop/GUI) ──────────────────────
    // BOM: tüm Compose yapaylarının sürümünü tek elden yönetir.
    val composeBom = platform(libs.compose.bom)
    implementation(composeBom)
    androidTestImplementation(composeBom)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.animation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.runtime)
    implementation(libs.androidx.compose.tooling.preview)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.hilt.navigation.compose)

    // ─── Serialization ────────────────────────────────────────────
    implementation(libs.gson)

    // ─── Testing ──────────────────────────────────────────────────
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
}
