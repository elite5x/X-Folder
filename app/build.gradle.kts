import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Properties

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
    alias(libs.plugins.ksp)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.hilt.android)
}

// ══════════════════════════════════════════════════════════════════
//  İMZALAMA (SIGNING) — "Uygulama yüklenmedi" hatasının çözümü
//
//  Android, İMZASIZ hiçbir APK'yı kurmaz:
//    INSTALL_PARSE_FAILED_NO_CERTIFICATES  → "Uygulama yüklenmedi"
//  Ayrıca `android:sharedUserId="android.uid.system"` (AOSP platform
//  anahtarı gerektirir) normal imzayla kurulumu reddettirir:
//    INSTALL_FAILED_SHARED_USER_INCOMPATIBLE
//
//  Bu yüzden:
//   • release/debug  → normal, KURULABİLİR uygulama (aşağıdaki imza)
//   • system         → sharedUserId + platform imzası (assembleSystem)
//
//  Anahtar kaynağı (ilk bulunan kazanır): keystore.properties → ortam
//  değişkenleri. Hiçbiri yoksa **debug anahtarına** düşülür; bu, APK'nın
//  yine de İMZALI ve kurulabilir olmasını sağlar (test/CI için).
//
//  keystore.properties (depoda TUTULMAZ — .gitignore):
//    RELEASE_STORE_FILE=/yol/xfolder-release.jks
//    RELEASE_STORE_PASSWORD=...
//    RELEASE_KEY_ALIAS=xfolder
//    RELEASE_KEY_PASSWORD=...
//  Platform (sistem) imzası için aynı anahtarlar PLATFORM_ önekiyle:
//    PLATFORM_STORE_FILE=... PLATFORM_KEY_ALIAS=platform ...
// ══════════════════════════════════════════════════════════════════
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) {
        keystorePropsFile.inputStream().use { load(it) }
    }
}
fun signingProp(key: String): String? =
    (keystoreProps.getProperty(key) ?: System.getenv(key))?.takeIf { it.isNotBlank() }

/** Üretim/geliştirme imza anahtarı verildi mi? */
val hasReleaseSigning: Boolean = signingProp("RELEASE_STORE_FILE") != null

/** AOSP platform imza anahtarı verildi mi? (yalnızca `system` varyantı) */
val hasPlatformSigning: Boolean = signingProp("PLATFORM_STORE_FILE") != null

/**
 * YAYIN KAPISI (fail-closed, rapor #3 / §10.3): release görevleri yalnızca
 * imza anahtarı VE üretim OTA anchor'ı mevcutsa çalışır.
 */
gradle.taskGraph.whenReady {
    val releaseRequested = allTasks.any { t ->
        t.name.contains("Release") &&
            listOf("assemble", "bundle", "package", "install").any { t.name.startsWith(it) }
    }
    if (releaseRequested) {
        val missing = mutableListOf<String>()
        if (!hasReleaseSigning) {
            missing += "RELEASE_STORE_FILE, RELEASE_STORE_PASSWORD, RELEASE_KEY_ALIAS, RELEASE_KEY_PASSWORD"
        }
        if (!rootProject.file("app/src/main/cpp/keys/ota_release_anchor.h").exists()) {
            missing += "app/src/main/cpp/keys/ota_release_anchor.h (üretim OTA anahtarı)"
        }
        if (missing.isNotEmpty()) {
            throw GradleException("YAYIN DERLEMESİ DURDURULDU — eksik: " + missing.joinToString("; "))
        }
    }
}

/**
 * Sürüm kaynağı (tek doğruluk noktası). Faz 3 kararı:
 *   versionName = MAJOR.MINOR.PATCH
 *   versionCode = MAJOR*10000 + MINOR*100 + PATCH   (1.0.0 = 10000)
 * versionCode monoton artmak ZORUNDADIR: OTA anti-rollback buna dayanır.
 */
val xfVersionMajor = 1
val xfVersionMinor = 1
val xfVersionPatch = 0
require(xfVersionMinor in 0..99 && xfVersionPatch in 0..99) {
    "versionCode şeması: MINOR ve PATCH 0..99 aralığında olmalı"
}
val xfVersionName = "$xfVersionMajor.$xfVersionMinor.$xfVersionPatch"
val xfVersionCode = xfVersionMajor * 10000 + xfVersionMinor * 100 + xfVersionPatch

android {
    namespace   = "com.xfolder.secure"
    // Compose-BOM 2026.06.01 + Hilt 2.60 AAR zeminleri (36 yetmedi) → 37.
    // targetSdk 36 (Faz 3 kararı: sideload dağıtımında da güncel API hedefi).
    // Edge-to-edge ve arka plan kısıtı davranışları CİHAZ TESTİNDE doğrulanmalı.
    compileSdk  = 37
    // X-Vault Modül 1: libxvault (C++20 NDK çekirdeği) için sabit NDK.
    ndkVersion  = "26.1.10909125"

    // NATİVE DERLEME — MODÜL SEVİYESİ cmake PATH (KRİTİK):
    // Bu blok olmadan AGP CMake'i HİÇ çalıştırmaz → libxvault.so APK'ya
    // girmez → açılışta "dlopen failed: library libxvault.so not found"
    // (Kasa İçe Aktar çökmesi). defaultConfig'deki externalNativeBuild
    // bloğu yalnızca BAYRAK geçirir; derleme bağlantısını BU blok kurar.
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }


    defaultConfig {
        applicationId   = "com.xfolder.secure"
        minSdk          = 26  // Android 8.0+ (StrongBox API min gereksinimi)
        targetSdk       = 36
        versionCode     = xfVersionCode
        versionName     = xfVersionName

        // Başlatıcı (activity-alias) varsayılan olarak ETKİN → uygulama
        // menüde görünür ve açılabilir. `system` varyantında kapatılır
        // (gölge mod: simgesiz, yalnızca sistem tarafından başlatılır).
        manifestPlaceholders["xVaultLauncherEnabled"] = "true"

        // ── X-Vault Modül 1: Native çekirdek (libxvault) ──────────
        // BoringSSL'li derleme (açık istekle): -PxvaultBoringSsl=true.
        // VARSAYILAN = JNI-Cipher yedeği: BoringSSL yolu FetchContent ile
        // boringssl.googlesource.com dev-klonu + ABI-başına ağır derleme
        // demektir (8 GB CI runner; OOM/süre riski). Yedek yol cihazın
        // Conscrypt'ini (donanım-hızlandırmalı AES-GCM) kullanır.
        val boringSsl = (project.findProperty("xvaultBoringSsl") as? String)?.toBooleanStrictOrNull() ?: false
        // ── X-Vault Modül 4: APK imzalayan-pin (64-hex; herkese-açık bilgi).
        // Pin-çıkarma: docs/MODULE_ANTI_TAMPER.md ("İmzalayan-pini üretimi").
        // Örn: ./gradlew assembleRelease -PxvaultSignerPin=<64-hex>
        // Verilmezse derleme UNPINNED olur (degraded-bulgu; fail-open DEĞİL).
        val signerPin = ((project.findProperty("xvaultSignerPin") as? String)?.trim()).orEmpty()
        // ── FAIL-SAFE: anti-tamper FATAL bulguda süreci sonlandırsın mı?
        // Varsayılan KAPALI → uygulama her durumda açılır, kasa-kapısı
        // kilitlenir (fail-closed sırlar, açılan uygulama).
        // Sertleştirilmiş dağıtım: ./gradlew assembleRelease -PxvaultTamperExitOnFatal=true
        val tamperExitOnFatal =
            (project.findProperty("xvaultTamperExitOnFatal") as? String)
                ?.toBooleanStrictOrNull() ?: false
        buildConfigField("boolean", "TAMPER_EXIT_ON_FATAL", tamperExitOnFatal.toString())
        // Faz 3 (OtaCheck): sabit yayın kanalı. Kullanıcı URL giremez.
        buildConfigField(
            "String",
            "OTA_INDEX_URL",
            "\"https://github.com/a23521745-hub/X-Folder/releases/latest/download/index.json\"",
        )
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

        // NOT: Room kullanılmadığı için (kodda `androidx.room` importu yok)
        // room.* işlemci argümanları kaldırıldı — kapt'in "tanınmayan seçenek"
        // uyarısını ve ölü işlemci yükünü ortadan kaldırır.

        // Native kütüphaneler
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    // ─────────────────────────────────────────────
    //  SIGNING CONFIGS
    // ─────────────────────────────────────────────
    signingConfigs {
        // Normal dağıtım imzası (keystore.properties / ortam değişkenleri).
        create("vaultRelease") {
            signingProp("RELEASE_STORE_FILE")?.let { path ->
                storeFile = rootProject.file(path)
                storePassword = signingProp("RELEASE_STORE_PASSWORD")
                keyAlias = signingProp("RELEASE_KEY_ALIAS")
                keyPassword = signingProp("RELEASE_KEY_PASSWORD")
            }
        }
        // AOSP platform imzası — YALNIZCA `system` varyantı için.
        create("platform") {
            signingProp("PLATFORM_STORE_FILE")?.let { path ->
                storeFile = rootProject.file(path)
                storePassword = signingProp("PLATFORM_STORE_PASSWORD")
                keyAlias = signingProp("PLATFORM_KEY_ALIAS")
                keyPassword = signingProp("PLATFORM_KEY_PASSWORD")
            }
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
                    arguments += listOf(
                        "-DXV_OTA_ENABLE_TEST_KEY=1",
                        // ÖRNEK (herkesçe bilinen) OTA anchor'ı yalnızca debug'da
                        // gömülür; release'te tanımsız → OTA fail-closed.
                        "-DXV_OTA_ALLOW_EXAMPLE_ANCHOR=ON",
                    )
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
            // YAYIN İMZASI (Faz 3, rapor #3): release HER ZAMAN vaultRelease ile
            // imzalanır. Anahtar yoksa aşağıdaki görev kapısı derlemeyi durdurur;
            // debug anahtarına SESSİZ düşüş yoktur.
            signingConfig = signingConfigs.getByName("vaultRelease")
            externalNativeBuild {
                cmake {
                    // Üretim OTA trust anchor'ı zorunlu (CMake FATAL_ERROR aksi hâlde).
                    arguments += listOf("-DXV_RELEASE_BUILD=ON")
                }
            }
            buildConfigField("boolean", "IS_SYSTEM_APP", "true")
            buildConfigField("String", "DB_SCHEMA_VERSION", "\"1\"")
        }

        // ─────────────────────────────────────────────
        //  SİSTEM DAĞITIMI (/system/priv-app) — ayrı varyant
        //  sharedUserId + android:persistent yalnızca burada
        //  (bkz. src/system/AndroidManifest.xml). Kurulum için AOSP
        //  platform anahtarı ZORUNLU; anahtar yoksa debug imzasına düşer
        //  (bu durumda cihaz kurulumu reddedebilir — beklenen davranış).
        // ─────────────────────────────────────────────
        create("system") {
            initWith(getByName("release"))
            signingConfig = if (hasPlatformSigning) {
                signingConfigs.getByName("platform")
            } else {
                signingConfigs.getByName("debug")
            }
            // Gölge mod: menüde simge YOK (sistem tarafından başlatılır).
            manifestPlaceholders["xVaultLauncherEnabled"] = "false"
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
    //  LINT — release derlemesinde KAPALI
    //  CI runner'i 8 GB; lintVital* görevleri bellek-zirvesi yapıp
    //  runner'i kilitliyordu (OOM). `assembleRelease` grafiğinden
    //  çıkarılır (bkz. .github/workflows/main.yml).
    // ─────────────────────────────────────────────
    lint {
        checkReleaseBuilds = false
        abortOnError       = false
    }

    // ─────────────────────────────────────────────
    //  PACKAGING: native .so paketleme ayarları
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
    // Kali gibi dağıtımlar rootfs'i .tar.XZ dağıtır (Java'da xz YOK) —
    // saf-Java XZ kod çözücü (SafeTar magic-sniff ile kullanır).
    implementation("org.tukaani:xz:1.10")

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
    // NOT: WorkManager bağımlılığı SÖKÜLDÜ (2026-09-22). Kodda hiç
    // kullanılmıyordu ama AAR manifest'iyle gelen androidx.startup
    // InitializationProvider, WorkManager'ı HER AÇILIŞTA otomatik
    // başlatıyordu → kendi Room/SQLite DB'sini (WorkDatabase) kuruyordu.
    // Release'de R8 (minify+optimize) yansımayla kurulan
    // WorkDatabase_Impl'in gövdesini sildiğinden açılışta
    // "Failed to create an instance of class
    // androidx.work.impl.WorkDatabase" çökmesi oluşuyordu.
    // Ölü bağımlılık söküldü: çökme sınıfı kökten yok, APK küçüldü,
    // kasa dizinine açılışta yazılan ikinci şifresiz DB kalktı.
    // (Günün birinde geri gerekirse: consumer proguard kurallarıyla
    // planlı ekleyin — körlemesine değil.)

    // ─── DI — Hilt ────────────────────────────────────────────────
    implementation(libs.hilt.android)
    // KSP: kapt'in javac-stub katmanı kaldırıldı (bkz. libs.versions.toml notu).
    ksp(libs.hilt.android.compiler)

    // ─────────────────────────────────────────────
    //  DATABASE — KALDIRILDI
    //  SQLCipher + Room bağımlılıkları kaldırıldı: kodda `androidx.room` /
    //  `net.zetetic` / `androidx.sqlite` kullanımı yok (0 import). Kaldırılan
    //  2023-tarihli Room 2.6.1 işlemcisi kapt işlemci yolundaydı ve `room.*`
    //  argümanlarını hiç tanımıyordu ("not recognized by any processor").
    // ─────────────────────────────────────────────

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
// ══════════════════════════════════════════════════════════════════
//  GEÇİCİ UYUM + KURULABİLİRLİK KANITI
//
//  Release artık İMZALI üretildiği için dosya adı `app-release.apk` olur.
//  `.github/workflows/main.yml` hâlâ eski adı yüklediğinden, iş akışı
//  güncellenene kadar imzalı APK'nın bayt-kopyası eski adla bırakılır
//  (kopya bayt-özdeş olduğundan imzası geçerli kalır).
//
//  Aynı görev, iş günlüğüne MAKİNE-OKUNUR kanıt basar (XVAULT_APK_EVIDENCE):
//    • apksigner verify  → APK gerçekten imzalı mı? (imzasız APK KURULAMAZ)
//    • aapt2 badging     → launchable-activity var mı? (yoksa açılacak giriş yok)
//    • aapt2 xmltree     → sharedUserId var mı? (varsa normal cihaz kurulumu
//                          INSTALL_FAILED_SHARED_USER_INCOMPATIBLE ile düşer)
//  İş akışı `app/build/outputs/apk/release/*.apk` kullanacak şekilde
//  güncellenince bu blok SİLİNEBİLİR (kanıt görevi ayrıca tutulabilir).
// ══════════════════════════════════════════════════════════════════
val xvReleaseApkDir = layout.buildDirectory.dir("outputs/apk/release")

val aliasLegacyReleaseApk = tasks.register("aliasLegacyReleaseApk") {
    description = "CI uyumu + kurulabilirlik kaniti (imza/launcher/sharedUserId)"
    group = "verification"
    val outDir = xvReleaseApkDir

    doLast {
        runCatching {
            val dir = outDir.get().asFile
            val signed = File(dir, "app-release.apk")
            val alias = File(dir, "app-release-unsigned.apk")
            val tag = "XVAULT_APK_EVIDENCE"

            if (!signed.exists()) {
                println("$tag HATA imzali APK yok: ${signed.absolutePath} " +
                    "(is akisi yukleme yolu bos kalir)")
                return@runCatching
            }

            Files.copy(
                signed.toPath(),
                alias.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )

            fun sha256(f: File): String =
                MessageDigest.getInstance("SHA-256")
                    .digest(f.readBytes())
                    .joinToString("") { "%02x".format(it) }

            println("$tag apk=${signed.name} boyut=${signed.length()}B sha256=${sha256(signed)}")
            println("$tag kopya=${alias.name} boyut=${alias.length()}B sha256=${sha256(alias)}")

            // ── SDK araçlarını bul (ANDROID_HOME/ANDROID_SDK_ROOT) ──
            val sdkRoot = sequenceOf(
                System.getenv("ANDROID_HOME"),
                System.getenv("ANDROID_SDK_ROOT"),
                System.getProperty("android.home"),
            ).filterNotNull().map { File(it) }.firstOrNull { it.isDirectory }

            fun tool(name: String): File? {
                val root = sdkRoot ?: return null
                val bt = File(root, "build-tools")
                if (!bt.isDirectory) return null
                return bt.listFiles()
                    ?.sortedByDescending { it.name }
                    ?.map { File(it, name) }
                    ?.firstOrNull { it.exists() }
            }

            fun run(vararg cmd: String): Pair<Int, String> {
                val pb = ProcessBuilder(*cmd).redirectErrorStream(true)
                val proc = pb.start()
                val out = proc.inputStream.bufferedReader().readText()
                val code = proc.waitFor()
                return code to out
            }

            // ── 1) İMZA DOĞRULAMASI ──
            val apksigner = tool("apksigner")
            if (apksigner != null) {
                val (code, out) = run(
                    apksigner.absolutePath, "verify", "--verbose", "--print-certs",
                    signed.absolutePath,
                )
                println("$tag apksigner_exit=$code")
                out.lineSequence()
                    .filter { it.isNotBlank() }
                    .take(8)
                    .forEach { println("$tag imza| $it") }
            } else {
                println("$tag UYARI apksigner bulunamadi (SDK build-tools yok)")
            }

            // ── 2) LAUNCHER GİRİŞİ ──
            val aapt2 = tool("aapt2")
            if (aapt2 != null) {
                val (_, badging) = run(aapt2.absolutePath, "dump", "badging", signed.absolutePath)
                println("$tag launcher| " +
                    (badging.lineSequence().firstOrNull { it.startsWith("launchable-activity:") }
                        ?: "launchable-activity YOK (uygulama menusunde gorunmez!)"))
                println("$tag paket| " +
                    (badging.lineSequence().firstOrNull { it.startsWith("package:") } ?: "?"))
                println("$tag sdk| " +
                    (badging.lineSequence().filter {
                        it.startsWith("sdkVersion:") || it.startsWith("targetSdkVersion:")
                    }.joinToString(" ")))

                // ── 3) sharedUserId (normal kurulumu engeller) ──
                val (_, xml) = run(
                    aapt2.absolutePath, "dump", "xmltree",
                    "--file", "AndroidManifest.xml", signed.absolutePath,
                )
                val hasSharedUid = xml.lineSequence().any { it.contains("sharedUserId") }
                println("$tag sharedUserId=${if (hasSharedUid) "VAR (normal cihazda KURULAMAZ)" else "yok"}")
                // Menu girisinin PAKETLENMIS manifestte oldugunun kaniti:
                xml.lineSequence()
                    .filter { it.contains("LauncherActivity") || it.contains("LAUNCHER") }
                    .take(6)
                    .forEach { println("$tag manifest| ${it.trim()}") }
            } else {
                println("$tag UYARI aapt2 bulunamadi (SDK build-tools yok)")
            }
        }.onFailure { e ->
            println("XVAULT_APK_EVIDENCE UYARI kanit uretilemedi: ${e.message}")
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  PROOT — İzole Alan motoru (termux/proot, BAĞIMSIZ ikili kaynak derlemesi)
//
//  Motor: termux/proot (PRoot'un Termux çatallaması, GPL-2.0). NEDEN: Termux
//  proot-distro bu sürümle S25 FE'de çalışıyor; ayrıca termux/proot PEEKDATA
//  sonrası errno'yu koruyan libc'lerde sahte -EFAULT'a yol açan kusuru kısmen
//  guard'lı — build_termux_proot.sh kalanını koşulsuz sıfırlar + doğrular.
//  CI başarısı cihaz kanıtı DEĞİLDİR; gerçek cihaz testi ayrıca gerekir.
//
//  LİSANS (ZORUNLU): termux/proot GPL-2.0; X-Folder Apache-2.0. PRoot ASLA
//  libxvault.so (JNI) içine BAĞLANMAZ — pty_bridge.cpp onu ayrı bir süreç
//  olarak execve eder. Bu görev yalnızca nativeLibraryDir'e konan, ayrı
//  çalıştırılabilir STATİK ikilileri üretir (CMake XVAULT_SOURCES'e
//  dokunulmaz; bkz. VENDOR.md):
//    jniLibs/<abi>/libproot.so          — tracer (PT_INTERP yok)
//    jniLibs/<abi>/libproot-loader.so   — loader (-Ttext=LOADER_ADDRESS)
//  Tracer VE loader AYNI termux/proot kaynağından derlenir; termux/proot'ta
//  32-bit ARM LOADER_ADDRESS = 0x20000000 (upstream v5.3.0: 0x10000000),
//  bu yüzden ikisi de bu kaynaktan üretilir (tracer↔loader uyumu).
// ═══════════════════════════════════════════════════════════════
val prootSourceVersion = "5.1.107.96"
val prootAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")
val prootOutDir = File(projectDir, "src/main/jniLibs")
val prootBuildScript = rootProject.file("scripts/build_termux_proot.sh")
val prootSourceSha256 = "28e0a1275420680ace26bcea811441ecdd7dfabdd62bb451d89dcba15b9934ef"
val prootNdkVersion = "26.1.10909125" // ndkVersion ile aynı (loader NDK clang için)

fun resolveNdkRootForProot(): File? {
    System.getenv("ANDROID_NDK_HOME")?.takeIf { it.isNotBlank() }?.let { p ->
        val f = File(p)
        if (File(f, "toolchains/llvm/prebuilt").isDirectory) return f
    }
    val localProps = Properties()
    rootProject.file("local.properties").takeIf { it.exists() }?.let { lp ->
        lp.inputStream().use { localProps.load(it) }
    }
    val sdk = System.getenv("ANDROID_HOME")
        ?: System.getenv("ANDROID_SDK_ROOT")
        ?: localProps.getProperty("sdk.dir")
    if (sdk != null) {
        val f = File(sdk, "ndk/$prootNdkVersion")
        if (File(f, "toolchains/llvm/prebuilt").isDirectory) return f
    }
    return null
}

val buildTermuxProot by tasks.registering {
    inputs.file(prootBuildScript)
    inputs.property("prootSourceVersion", prootSourceVersion)
    inputs.property("prootSourceSha256", prootSourceSha256)
    // Tracer + loader aynı scriptten üretilir; ikisini de çıktı olarak bildir.
    outputs.files(
        prootAbis.flatMap { abi ->
            listOf(
                File(prootOutDir, "$abi/libproot.so"),
                File(prootOutDir, "$abi/libproot-loader.so"),
            )
        },
    )
    doLast {
        val workDir = File(projectDir, "build/termux-proot-build")
        val process = ProcessBuilder(
            "bash",
            prootBuildScript.absolutePath,
            prootOutDir.absolutePath,
            workDir.absolutePath,
        ).directory(rootProject.projectDir).redirectErrorStream(true)
        // Loader NDK clang ile derlenir; script XVAULT_NDK_ROOT ortam değişkenini kullanır.
        resolveNdkRootForProot()?.let { ndk ->
            process.environment()["XVAULT_NDK_ROOT"] = ndk.absolutePath
        }
        val started = process.start()
        val output = started.inputStream.bufferedReader().use { it.readText() }
        val exitCode = started.waitFor()
        if (output.isNotBlank()) println(output.trimEnd())
        if (exitCode != 0) {
            // Ham iş günlüğü bazı ortamlarda erişilemez; gerçek make/clang hatasını
            // doğrudan check-run annotation'ı olarak yüzeye çıkar (REST API'den okunabilir).
            val tail = output.trimEnd().takeLast(3500)
                .replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            println("::error title=termux/proot build FAILED exit=$exitCode::$tail")
            throw GradleException(
                "termux/proot $prootSourceVersion kaynak derlemesi başarısız (exit=$exitCode). " +
                    "Gerekli host/cross derleyicilerini (crossbuild-essential-arm64/armhf), " +
                    "libtalloc-dev ve NDK $prootNdkVersion'ü denetleyin.",
            )
        }
    }
}


// jniLib birleştirme görevleri termux/proot tracer+loader derlemesini bekler (tüm varyantlar).
tasks.configureEach {
    if (name.startsWith("merge") && name.endsWith("JniLibFolders")) {
        dependsOn(buildTermuxProot)
    }
}

// assembleRelease bittiğinde kopya + kanıt üret.
tasks.matching { it.name == "assembleRelease" }.configureEach {
    finalizedBy(aliasLegacyReleaseApk)
}
