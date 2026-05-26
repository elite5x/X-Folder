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
    alias(libs.plugins.hilt.android)
}

android {
    namespace   = "com.xfolder.secure"
    compileSdk  = 34

    defaultConfig {
        applicationId   = "com.xfolder.secure"
        minSdk          = 26  // Android 8.0+ (StrongBox API min gereksinimi)
        targetSdk       = 34
        versionCode     = 1
        versionName     = "1.0.0"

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

    kotlinOptions {
        jvmTarget = "17"
        freeCompilerArgs += listOf(
            "-Xopt-in=kotlinx.coroutines.ExperimentalCoroutinesApi",
            "-Xopt-in=kotlinx.coroutines.FlowPreview"
        )
    }

    buildFeatures {
        viewBinding    = true
        buildConfig    = true
    }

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
        }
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

    // ─── Serialization ────────────────────────────────────────────
    implementation(libs.gson)

    // ─── Testing ──────────────────────────────────────────────────
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
}
