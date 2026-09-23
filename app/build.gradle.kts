import java.net.HttpURLConnection
import java.net.URL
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

android {
    namespace   = "com.xfolder.secure"
    // Compose-BOM 2026.06.01 + Hilt 2.60 AAR zeminleri (36 yetmedi) → 37.
    // targetSdk 34'te kalır (çalışma-zamanı davranışı değişmez).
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
        targetSdk       = 34
        versionCode     = 2
        versionName     = "1.1.0"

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
            // KURULABİLİRLİK: release artık İMZALI üretilir. Özel anahtar
            // verilmediyse debug anahtarına düşülür (APK yine kurulabilir;
            // üretim için keystore.properties verin).
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("vaultRelease")
            } else {
                signingConfigs.getByName("debug")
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
    //  jniLibs: libxvault.so (CMake) + libproot.so (prebuilt) paketleme
    //  libxvault.so CMake ile üretilir (externalNativeBuild) → 
    //  intermediates/merged_native_libs → APK jniLibs/arm64-v8a/.
    //  Bu kaynak-dizin tanımı proot ön-yapılı ikililerin yolunu garanti eder.
    // ─────────────────────────────────────────────
    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
        }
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
    // Kali/Arch/Fedora/Debian gibi dağıtımlar rootfs'i .tar.XZ dağıtır (Java'da xz YOK) —
    // .tar.gz → GZIPInputStream, .tar.xz → XZCompressorInputStream (commons-compress + xz)
    // SafeTar URL uzantısına göre otomatik seçer (magic-sniff + extension fallback).
    implementation("org.apache.commons:commons-compress:1.26.0")
    implementation("org.tukaani:xz:1.9")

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

// ═══════════════════════════════════════════════════════════════════
//  PROOT — İzole Alan motoru (derleme-zamanı indirme, sha256 pini)
//
//  proot ikilisi APK'ya jniLibs/<abi>/libproot.so olarak girer →
//  nativeLibraryDir'e çıkar → targetSdk 30+ altında filesDir'den
//  execve YASAK olduğu için yürütülebilir TEK kullanıcı dizini budur.
//  Kaynak: RESMİ proot-me/proot v5.3.0 release varlıkları (GitHub).
//  Pin: aşağıdaki PROOT_SHA256 haritası. İlk derlemede hash'ler log'a
//  yazılır (XVAULT_PROOT_EVIDENCE); SONRAKİ commit'te sabitlenir.
//  Uyuşmazlık → derleme KIRILIR (fail-closed).
// ═══════════════════════════════════════════════════════════════════
val prootVersion = "5.3.0"
val prootAssetArch = mapOf(
    "arm64-v8a" to "aarch64",
    "armeabi-v7a" to "arm",
    "x86_64" to "x86_64",
)
// abi → sha256 (hex). Boş = henüz sabitlenmedi (log'dan alınır).
val prootSha256 = mapOf<String, String>(
    // Resmî proot-me/proot v5.3.0 release varlıkları — CI log kanıtından
    // sabitlendi (run 35691439075; XVAULT_PROOT_EVIDENCE satırları).
    "arm64-v8a" to "fa10b1a7818c2f5b1dcb5834450570c368c9ecf66d31521509621b95c4538a45",
    "armeabi-v7a" to "bf186a37c7a19621e5bf3cfdf6bce54bfa2e220f91eb7196318e699ac174cc69",
    "x86_64" to "d1eb20cb201e6df08d707023efb000623ff7c10d6574839d7bb42d0adba6b4da",
)
val prootOutDir = File(projectDir, "src/main/jniLibs")

val fetchProot by tasks.registering {
    outputs.files(prootAssetArch.keys.map { File(prootOutDir, "$it/libproot.so") })
    doLast {
        val outRoot: File = prootOutDir
        prootAssetArch.forEach { (abi, assetArch) ->
            val outDir = File(outRoot, abi)
            val outFile = File(outDir, "libproot.so")
            if (outFile.isFile && outFile.length() in 300_000L..8_000_000L) {
                return@forEach // önbellek geçerli
            }
            outDir.mkdirs()
            val url = "https://github.com/proot-me/proot/releases/download/" +
                "v$prootVersion/proot-v$prootVersion-$assetArch-static"
            println("XVAULT_PROOT_EVIDENCE indiriliyor abi=$abi url=$url")
            val conn = URL(url).openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = 20_000
                conn.readTimeout = 60_000
                conn.instanceFollowRedirects = true
                conn.inputStream.use { input ->
                    outFile.outputStream().use { input.copyTo(it) }
                }
            } finally {
                conn.disconnect()
            }
            val len = outFile.length()
            if (len !in 300_000L..8_000_000L) {
                throw GradleException("proot boyut şüpheli: abi=$abi size=$len")
            }
            val head = outFile.inputStream().use { f ->
                val b = ByteArray(4)
                f.readNBytes(b, 0, 4)
                b
            }
            if (head[0] != 0x7f.toByte() || head[1] != 'E'.code.toByte() ||
                head[2] != 'L'.code.toByte() || head[3] != 'F'.code.toByte()
            ) {
                throw GradleException("proot ELF değil: abi=$abi")
            }
            val md = MessageDigest.getInstance("SHA-256")
            outFile.inputStream().use { f ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val r = f.read(buf)
                    if (r < 0) break
                    md.update(buf, 0, r)
                }
            }
            val hex = md.digest().joinToString("") { b: Byte -> "%02x".format(b) }
            println("XVAULT_PROOT_EVIDENCE abi=$abi size=$len sha256=$hex")
            val expected = prootSha256[abi]
            if (!expected.isNullOrEmpty() && !hex.equals(expected, ignoreCase = true)) {
                throw GradleException(
                    "proot sha256 UYUŞMAZLIĞI: abi=$abi beklenen=$expected gerçek=$hex",
                )
            }
        }
    }
}

// jniLib birleştirme görevleri indirmeden önce ikiliyi bekler (tüm varyantlar).
tasks.configureEach {
    if (name.startsWith("merge") && name.endsWith("JniLibFolders")) {
        dependsOn(fetchProot)
    }
}

// assembleRelease bittiğinde kopya + kanıt üret.
tasks.matching { it.name == "assembleRelease" }.configureEach {
    finalizedBy(aliasLegacyReleaseApk)
}
