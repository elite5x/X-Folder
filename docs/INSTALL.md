# X-Vault — KURULUM KILAVUZU

> **Kısa cevap:** "Uygulama yüklenmedi" hatasının nedeni, CI artifact'ının
> **imzasız** (`app-release-unsigned.apk`) olması ve manifest'te
> `sharedUserId="android.uid.system"` bulunmasıydı. İkisi de düzeltildi
> (bkz. §1). Artık indirdiğiniz APK doğrudan kurulabilir.

## ADB'siz tanılama

X-Folder'ın gerçek Android logcat kayıtlarını **Sistem Durumu → X-Folder Gerçek Android Logcat'i** kartında uygulama UID/PID filtresiyle okuyup kopyalayabilirsiniz. Seçilmiş başlangıç/Terminal tanı olayları ayrı karttadır. Kapsam ve gizlilik sınırları için [`MODULE_LIVE_DIAGNOSTICS.md`](MODULE_LIVE_DIAGNOSTICS.md) belgesine bakın.

---

## 1. Neden "Uygulama yüklenmedi"?

Android, kurulan **her** APK'nın imzalı olmasını zorunlu kılar. Üç ayrı
engel vardı:

| # | Engel | Android'in verdiği hata | Sonuç |
|---|---|---|---|
| 1 | APK **imzasız** üretiliyordu (`signingConfig` kasıtlı boş) | `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | Dosya yöneticisinden/`adb install` ile **"Uygulama yüklenmedi"** |
| 2 | Manifest: `android:sharedUserId="android.uid.system"` | `INSTALL_FAILED_SHARED_USER_INCOMPATIBLE` | Platform (AOSP) anahtarıyla imzalanmamış APK **hiç kurulamaz** |
| 3 | Hiç `LAUNCHER` girişi yok (tüm aktiviteler `exported=false`) | — | Kurulsa bile **menüde simge yok**, açılacak bileşen bulunamaz |

Ek not: `app/src/main/AndroidManifest.xml` içinde `<service android:persistent>`
**geçersiz** bir nitelikti (yalnızca `<application>` düzeyinde tanımlıdır).

### Uygulanan düzeltmeler

| Düzeltme | Dosya |
|---|---|
| **İmzalama**: release artık imzalı üretilir; özel anahtar yoksa debug anahtarına düşer (APK yine kurulabilir) | `app/build.gradle.kts` → `signingConfigs` + `release { signingConfig = … }` |
| **sharedUserId + persistent** yalnızca `system` varyantına taşındı | `app/src/system/AndroidManifest.xml` (yeni) |
| **Launcher girişi**: ince `LauncherActivity` (`exported=true`, MAIN/LAUNCHER) → `GuiDesktopActivity`'yi açar; kasa arayüzü `exported=false` kalır | `app/src/main/AndroidManifest.xml` + `ui/LauncherActivity.kt` |
| **Kanıt görevi**: her CI çalıştırması imza + launcher + sharedUserId durumunu günlüğe basar | `app/build.gradle.kts` → `aliasLegacyReleaseApk` |

---

## 1.1 Doğrulama kanıtı (paketlenmiş APK'dan)

> **En güncel kanıt — CI run `35712501903`** (ağlı geliştirici kabuğu
> opt-in'i; bkz. MODULE_ISOLATION_STRATEGY.md §7): `BUILD SUCCESSFUL in
> 6m 45s`; APK `app-release.apk` **6.556.090 B**, sha256 `41ff0a33…6687`;
> `apksigner_exit=0` → **Verifies (v2)**; `launchable-activity:
> com.xfolder.secure.ui.LauncherActivity` ('X Folder');
> `sharedUserId=yok`. Önceki kanıtlar: `35710850998` (GUI argv + WASM
> kararı §8), `35709281612` (L3.2 izole-önizleme), `35706732559` (L3.1),
> `35704750003` (kurtarma UI), `35691439075` (libxvault.so + sandbox,
> **En güncel kanıt — CI run `35723674461`** (tavan düzeltmesi): APK
> **6.580.782 B**, sha256 `adab770e…24a5`; versionCode='2'
> versionName='1.1.0'; **Verifies (v2)**; launcher ✓. Özel dağıtım
> indirme/yerel-tar tavanı **2 GiB** (Alpine 48 MiB tavanı korunur);
> SafeTar açma 2 GiB / dosya 256 MiB — Kali/Ubuntu/Arch ARM tavana
> takılmaz. Önceki: `35720704996` (sürüm 1.1.0/2),
> APK **6.580.626 B**, sha256 `0e10f3ba…b2e18`; `versionCode='2'
> versionName='1.1.0'` (APK manifest'inden teyitli); **Verifies (v2)**;
> launcher ✓; `sharedUserId=yok`. Sistem Durumu ekranı sürümü gösterir —
> **1.1.0 görmüyorsan eski APK'dasın** (cihaz düzeltmeleri §1.5 yalnız
> 1.1.0'da). Önceki: `35718981050` (URL kalıcılığı), `35717324477`
> (dağıtım kısayolları + XZ), `35715473771` (cihaz düzeltmeleri + OTA/
> Distro, §1.5), `35712501903` (ağlı dev-kabuğu),
> `35710850998` (GUI argv + WASM §8), `35709281612` (L3.2), `35706732559`
> (L3.1), `35704750003` (kurtarma UI), `35691439075` (§1.4).
> İlk kanıt run `35443419965`.
>
> **Üretim imzası (A-1):** debug-anahtarlı şipşen APK'ları üretim anahtarına
> geçirmek için adım-adım rehber: `docs/RELEASE_SIGNING.md` (yalnız
> kullanıcı adımı; kod hazır).

Derleme sonrası `aapt2`/`apksigner` ile **APK'nın kendisi** denetlenir; günlükte:

```
XVAULT_APK_EVIDENCE apk=app-release.apk boyut=2734865B sha256=a5e56b3e…
XVAULT_APK_EVIDENCE apksigner_exit=0
XVAULT_APK_EVIDENCE imza| Verifies
XVAULT_APK_EVIDENCE imza| Verified using v2 scheme (APK Signature Scheme v2): true
XVAULT_APK_EVIDENCE launcher| launchable-activity: name='com.xfolder.secure.ui.LauncherActivity' label='X Folder'
XVAULT_APK_EVIDENCE sharedUserId=yok
XVAULT_APK_EVIDENCE manifest| A: …:name="android.intent.category.LAUNCHER"
```

| Kontrol | Sonuç | Anlamı |
|---|---|---|
| `apksigner verify` | **Verifies** (v2) | APK **imzalı** → kurulabilir |
| `launchable-activity` | **LauncherActivity** | Menüde **"X Folder"** simgesi var, açılabilir |
| `sharedUserId` | **yok** | Normal cihazda kurulum engeli yok |
| CI durumu | **BUILD SUCCESSFUL** | Sıfır hata |

> Önceki (hatalı) artifact ile karşılaştırma: run `35443037149` çıktısında
> `launchable-activity YOK` görünüyordu — bu yüzden `activity-alias` yerine
> gerçek `LauncherActivity` kullanıldı.

---

## 1.2 Samsung Device Care / "Derin uyku" (B-3 düzeltmesi)

Samsung, geçen hafta biriken çökmeler için uygulamayı "derin uyku"ya
almayı önerir. Bu kayıtlar ESKI yapıtlardan geliyordu; kökler KAPANDI:

| Eski çökme kaynağı | Düzeltme |
|---|---|
| Strict anti-tamper tek FATAL bulguda `_exit(1)` | `TAMPER_EXIT_ON_FATAL=false` (varsayılan) + native `g_strict=false` başlangıcı → süreç **asla** kendi kendini öldürmez |
| Android 14 FGS tipi eksik (`MissingForegroundServiceTypeException`) | `startForeground(id, n, FOREGROUND_SERVICE_TYPE_SPECIAL_USE)` (API 29+ tipli çağrı) |
| `:xfolder_core` / `:xfolder_crypto` süreçlerinde Application.onCreate ağır init ×3 | `BootScope` süzgeci: ağır başlatma YALNIZCA ana süreçte (pil tüketimi düştü) |
| Ana iş parçacığında native tarama (ANR) | onCreate SIFIR riskli iş; anti-tamper/motor/servis arka planda |
| UI kurulum hatası → süreç çökmesi | `LauncherActivity`/`MainActivity` runCatching + **Güvenli Mod** (düz-View) düşüşü; hata `files/diag/last_crash.txt` |

**Kurtarma parolası (Crypt14 modeli, format-seviyesi):**
Kasa girdisi için parola-kurtarmayı etkinleştirdiğinizde DEK, parolanızdan
türetilen anahtarla ikinci kez sarılıp `.xvf1.rec` yan-dosyasına yazılır.
Parola **hiçbir yere yazılmaz** → telefon değişirse/Keystore sıfırlanırsa:
kasa dosyası + `.rec` + parola ile veri **taşınabilir** kurtarılır
(`restoreWithRecoveryPassphrase`). Zarfı silmek yalnızca parola-yolunu
kapatır; normal TEE yolu etkilenmez.

**UI (run `35704750003` ile):** *Sistem Durumu* → **"Kurtarma Parolası
(Crypt14)"** kartı. Her kasa girdisi için zarf durumu (AÇIK/KAPALI) ve
eylemler: **Ayarla/Değiştir** (parola + onay; ≥8 karakter),
**Doğrula** (sabit-zamanlı DEK karşılaştırması), **Geri yükle** (Keystore
yeniden sarma — atomik), **Kaldır**. Girilen parola hiçbir yere yazılmaz;
CharArray bellekte sıfırlanır.

**Açılış yolu değişti + otomatik kurtarma (run `35681302218` ✅ SUCCESS,
`BUILD SUCCESSFUL in 6m 34s`; APK 2.475.116 B; sha256 `872dfc77…`):**

- **Launcher artık önce Sistem Durumu'nu açar** (doğrudan kasa kabuğu
  yerine) → uygulama her koşulda bir ekran çizer; Kasa sekmesi/düğmesi ile
  kabuk açılır.
- **SafeModeActivity** (Hilt/Compose'suz düz ekran): çökme anında
  otomatik açılır; çökme kaydını gösterir, **Paylaş** ile iletir.

**Hâlâ çöküyorsa — kanıt toplayın (yeni, run `35637783432`):**

1. **Native çökme kaydı** artık da tutulur: `crash_capture.cpp` —
   SIGABRT/SIGBUS/SIGILL/SIGFPE sinyalleri `files/diag/last_native_crash.txt`'e
   yazılır (SIGSEGV/SIGQUIT bilinçli olarak yakalanmaz: ART sahipliğinde;
   kayıt sonrası önceki handler'a devredilir → tombstone bozulmaz).
2. **Launcher→Kasa yolu fail-safe:** `GuiDesktopActivity` çökerse süreç
   ÖLMEZ; düz-View güvenli moda düşer + kayıt yazar + "Sistem Durumunu aç".
3. Android logcat'ten X-Folder süreçlerine ait gerçek kayıtlar için **Sistem Durumu → X-Folder Gerçek Android Logcat'i → Uygulama Logcat'ini Kopyala**'yı kullanın. Yalnız X-Folder UID/PID'si filtrelenir; OneUI/diğer uygulama logları sorgulanmaz. Seçilmiş olay akışını ve varsa önceki çökme raporunu ayrıca **X-Folder Seçilmiş Olay Tanılaması → Olayları Kopyala** ile alabilirsiniz.
4. Önce **en son APK'yı kurduğunuzdan** emin olun: run `35637783432`
   (`BUILD SUCCESSFUL in 6m 21s`; APK 2.472.420 B; sha256 `017a7efd…`;
   `apksigner Verifies (v2)`; launcher ✓; `sharedUserId=yok`). Eski
   yapıt kuruluysa tüm düzeltmeler devre dışıdır.

**Doğrulama:** CI run `35451761064` ✅ SUCCESS — `BUILD SUCCESSFUL in 5m 3s`;
APK 2.472.476 B (artifact 1.891.242 B; sha256 `c0f9b067…`), `apksigner
Verifies (v2)`, launcher ✓, `sharedUserId=yok`.

**Kullanıcı yapması gerekenler (Samsung):**
1. Uygulamayı açın → **Sistem Durumu** sekmesi → *Batarya Kısıtı* kartında
   "Kısıtlamasız batarya izni ver" düğmesine dokunun.
2. Ayarlar → Pil → Arka plan kullanımı → **X Folder** → **Kısıtlamayın**.
3. Device Care → Pil → Uygulama güç tasarrufu → X Folder → **Kısıtlama yok**.
4. X Folder Device Care listesindeyse: uygulama kartına dokunup
   "Derin uyku" önerisini REDDEDİN (kısıt kaldırıldıkça sistem servisi
   serbest çalışır).

---

## 1.3 Açılış çökmesi kökten çözüldü: ölü WorkManager bağımlılığı söküldü

**Belirti (cihaz logcat'i):** `Failed to create an instance of class
androidx.work.impl.WorkDatabase` — uygulama hiçbir ekran göstermeden
kapanıyordu.

**Kök neden zinciri:**

1. `work-runtime-ktx 2.9.0` bağımlılığı bildirilmişti ama kodda
   **sıfır kullanım** vardı.
2. Kütüphane AAR manifest'iyle birleşen `androidx.startup`
   InitializationProvider, WorkManager'ı **her açılışta** (herhangi bir
   Activity'den önce) otomatik başlatıyordu → kendi Room/SQLite
   veritabanını (`WorkDatabase`) kuruyordu.
3. Release derlemesinde R8 (`minifyEnabled=true` +
   `proguard-android-optimize.txt`) yansımayla kurulan `WorkDatabase_Impl`
   gövdelerini siliyordu → açılışta `IllegalStateException`.

**Neden keep kuralı DEĞİL, sökme?** `-keep class androidx.work.**` çöken
sınıfı korurdu ama (a) hiç kullanılmayan ölü kodu APK'da tutmaya devam
ederdi, (b) her açılışta kasa dizinine ikinci bir **şifresiz** veritabanı
yazılmasını sürdürürdü, (c) startup provider'ının otomatik başlatma
yüzeyini bırakırdı. Ölü bağımlılık söküldü: sınıf artık APK'da YOK →
çökme sınıfı imkânsız. (`androidx.room` / `androidx.sqlite.db` /
`net.sqlcipher` keep kuralları da kaldırıldı — o kütüphaneler zaten yok;
X-Vault XVF1 özel ikili format + Android Keystore kullanır.)

**Kanıt — CI run `35686423805`** (`2d01fba`) ✅ SUCCESS 5m40s: APK
**2.331.320 B** (sha256 `9a67f0c3…d817d`; bir önceki derlemeye göre
**−144 KB** = sökülen ölü yığın), `minifyReleaseWithR8` ✓,
`apksigner Verifies (v2)` ✓, launcher ✓, `sharedUserId=yok`.

---

## 1.4 İzole Alan: "libxvault.so not found" + "sandbox kurulu değil" kökten çözüldü

**HATA 1 — Kasa İçe Aktar çökmesi** (`dlopen failed: library "libxvault.so"
not found`):

| | |
|---|---|
| Kök neden | `app/build.gradle.kts`'te **modül-seviyesi `externalNativeBuild { cmake { path } }` bloğu yoktu** → AGP CMake'i hiç çalıştırmıyordu → `libxvault.so` APK'ya hiç girmiyordu. (`defaultConfig`'deki blok yalnızca bayrak geçirir.) |
| Ek bulunan | Native kaynaklar ilk kez derlendiğinde hiç-derlenmemiş eski hatalar çıktı: `GetByteArrayLength` (JNI'de yok → `GetArrayLength`), `NewDirectByteBuffer` const-cast, `syscall()` için `<unistd.h>` |
| Çözüm | cmake path bloğu eklendi; JNI düzeltmeleri yapıldı; BoringSSL varsayılanı `false` (FetchContent dev-klonu yerine Conscrypt yedeği — CI OOM güvenliği; `-PxvaultBoringSsl=true` ile açılır) |

**HATA 2 — Terminal "sandbox kurulu değil":** kurulumu yapan KOD hiç
yoktu. Artık **`SandboxManager.setupSandbox()`** var:

1. **İlk açılışta otomatik** başlar (`sandbox-setup` önyükleme adımı).
2. Resmî **Alpine minirootfs 3.22.2** indirilir (`dl-cdn.alpinelinux.org`,
   sürüm + **sha256 PINLİ** — uyuşmazlıkta kurulum REDDEDİLİR).
3. **`SafeTar`** ile güvenli çıkarım (yol-kaçışı/zip-bombası korumalı;
   `SafeTarTest`), staging → marker (`.xv-rootfs-ok`) → **atomik rename**.
4. **`proot` ikilisi ağdan indirilmez**: resmî proot-me **v5.3.0**
   derleme-sırasında URL+sha256 pinli iner ve APK'ya
   `jniLibs/<abi>/libproot.so` olarak girer → `nativeLibraryDir`'den
   çalışır. Neden: targetSdk 30+ apps filesDir'den execve çağıramaz
   (SELinux W^X); nativeLibraryDir yürütülebilir tek kullanıcı dizinidir.
5. **Uçbirim kapısı (fail-closed):** rootfs yokken oturum AÇILMAZ;
   Terminal ekranı kurulum ilerlemesini (indir → doğrula → aç) gösterir;
   kurulum bitince oturum kendiliğinden başlar.
6. **seccomp uyumu:** PRoot izleyicisi ptrace olmadan çalışamaz →
   `XV_SECCOMP_PTRACE=1` kapılı TEK istisna; `mount`/`bpf`/`process_vm_*`
   ve **ağ** hâlâ engelli (izole alan varsayılanı ağsız kalır).

**Ayrıca:** manifest'e `INTERNET` izni eklendi — izin YOKKEN WebView
`net::ERR_CACHE_MISS` verir (Web sekmesi hatasının kök nedeni buydu);
rootfs indirmesi için de zorunludur.

**Kanıt — CI run `35691439075`** (`033794e`) ✅ SUCCESS 6m59s: APK
**6.537.314 B** (sha256 `341ad7cb…dceb2`; artış = `libxvault.so` + `libproot.so`
×3 ABI), NDK 26.1 CMake 3 ABI ✓, `minifyReleaseWithR8` ✓, `apksigner
Verifies (v2)` ✓, launcher ✓, `sharedUserId=yok`.

---

## 1.5 Cihaz-gerçeği düzeltmeleri (2026-09-22 — kullanıcı ekran görüntüleri)

| Hata (cihaz) | Kök neden | Çözüm |
|---|---|---|
| Kasa İçe Aktar → "kasa kilitli (güvenlik: FATAL, maske=0x4402): Hata-ayıklayıcı izliyor (ptrace reddi)" | `0x2`=TRACEME-EPERM **yanlış-pozitifi**: API 36+ OEM-kısıtlı ortamda `PTRACE_TRACEME` EPERM döner (kanıt: aynı maskede TracerPid-bitı YOK → gerçek izleyici yok). Ayrıca `0x4000`=SIGNER_UNPINNED CI derlemelerinde **kaçınılmaz** (A-1 pini öncesi) → eski "degraded da kilitler" politikası kasa-hiç-açılmaz üretiyordu | `DEBUGGER_TRACEME` fatal→**degraded** (native `kTfFatalMask` aynası + Kotlin); **yalnız FATAL kilitler** — DEGRADED uyarı olarak Sistem Durumu'nda görünür; gerçek izleyici (`TRACERPID`) FATAL kalmıştır |
| Terminal → "sandbox kurulumu başarısız: güvensiz dizin adı: ./" | Alpine minirootfs tar'ının İLK girdisi `"./"`; `sanitizePath` boş-kalan adı redsediyordu | `"./"` = kökün kendisi kabul; `SafeTarSanitizeTest` ile kilitlendi |

**Dağıtım kısayolları + XZ (run `35717324477`):** SafeTar artık
magic-sniff ile **XZ** (.tar.xz — org.tukaani:xz:1.10, saf-Java) ve gzip
destekler; açma sınırı 2 GiB, özel indirme tavanı 2 GiB. Hazır resmî kısayollar (ABI-duyarlı):
**Ubuntu 24.04** (cdimage ubuntu-base), **Debian stable** (debuerreotype
resmî docker-kökü), **Arch ARM** (os.archlinuxarm latest), **Kali minimal**
(kali.download nethunter rootfs). Linux Mint / Pardus / CachyOS'un resmî
arm64 rootfs'i yoktur → Debian/Ubuntu tabanı veya "Cihazdan tar seç"
(Andronix tarzı) yolu önerilir.

Yeni kartlar (Sistem Durumu): **OTA Güncellemeleri (OTM1)** — zarf-only
"Güncellemeleri Denetle" (`OtaManager.check`; yük indirilmez);
**Dağıtım Merkezi (Güvenli PRoot)** — OTA'dan bağımsız rootfs kurulumu:
URL + opsiyonel sha256 pini VEYA cihazdan tar.gz seçimi (Andronix tarzı);
Ubuntu 24.04 ABI-duyarlı ön-doldurma; kurulum atomiktir (staging → marker
→ rename) ve uçbirim bir sonraki açılışta yeni dağıtımı boot eder.


## 2. Normal kurulum (herhangi bir cihaz, root gerekmez)

```bash
# 1) CI artifact'ını indirin (Actions → son başarılı run → XFolder-APK)
unzip XFolder-APK.zip          # app-release-unsigned.apk (artık İMZALI kopya)

# 2) Kurun
adb install -r app-release-unsigned.apk

# veya telefonda: Dosyalar → APK'ya dokun → "Bilinmeyen kaynaklara izin ver"
```

Kurulumdan sonra menüde **"X Folder"** simgesi görünür ve uygulama açılır
(`LauncherActivity` → `GuiDesktopActivity`: Terminal / Masaüstü / Dosyalar / Web sekmeleri).

> **"İmzalar uyuşmuyor"** (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`) alırsanız,
> daha önce farklı anahtarla imzalanmış bir sürüm kuruludur:
> `adb uninstall com.xfolder.secure` sonra tekrar kurun.

### Güncelleme (Faz 3): "Güncellemeleri Denetle"

- Uygulamada **Sistem Durumu → Güncellemeler** kartındaki **Güncellemeleri Denetle**
  düğmesine basın. Adresi siz girmezsiniz; kaynak uygulamaya gömülüdür (GitHub Releases).
- Sonuç bir güncelleme gösterirse **Uygula** düğmesi görünür. Uygulama güncellemesi
  için Android'in **kurulum onay ekranı** açılır; onaylamadan hiçbir şey kurulmaz.
- Güncelleme imzası (Ed25519) doğrulanmadan hiçbir paket işlenmez.
- Debug (CI artifact) sürümünden release sürümüne geçişte imza farkı nedeniyle bir kez
  kaldırıp yeniden kurmanız gerekir. Kaldırma uygulama verisini siler; önce yedek alın.

### Kendi anahtarınızla imzalamak (üretim)

Depoda anahtar **tutulmaz**. `keystore.properties` (gitignore'da) oluşturun:

```properties
RELEASE_STORE_FILE=/yol/xfolder-release.jks
RELEASE_STORE_PASSWORD=…
RELEASE_KEY_ALIAS=xfolder
RELEASE_KEY_PASSWORD=…
```

Anahtar üretimi:
```bash
keytool -genkeypair -v -keystore xfolder-release.jks -alias xfolder \
  -keyalg RSA -keysize 4096 -validity 10000
```
Aynı anahtar kullanılmadıkça cihaz **güncelleme kuramaz** (imza uyuşmazlığı).

---

## 3. Sistem uygulaması kurulumu (`android.uid.system`)

`sharedUserId="android.uid.system"`, `android:persistent="true"` ve gizli
(gölge) mod **yalnızca** `system` varyantındadır. Bu APK **AOSP platform
anahtarıyla** imzalanmadan kurulamaz.

```bash
# Platform anahtarı: AOSP build/target/product/security/platform.{x509.pem,pk8}
# (JKS/PKCS12 karşılığı üretin)
cat > keystore.properties <<'EOF'
PLATFORM_STORE_FILE=/yol/platform.jks
PLATFORM_STORE_PASSWORD=…
PLATFORM_KEY_ALIAS=platform
PLATFORM_KEY_PASSWORD=…
EOF

./gradlew assembleSystem                      # platform imzası + gizli mod
adb root && adb remount
adb push app/build/outputs/apk/system/app-system.apk /system/priv-app/XFolder/XFolder.apk
adb shell chmod 644 /system/priv-app/XFolder/XFolder.apk
adb reboot
```

Alternatif (harici imzalama, CI artifact'ı için):
```bash
apksigner sign --key platform.pk8 --cert platform.x509.pem \
  --out XFolder-platform.apk app/build/outputs/apk/release/app-release.apk
```

Doğrulama:
```bash
apksigner verify --print-certs XFolder-platform.apk
adb shell dumpsys package com.xfolder.secure | grep -i "userId\|sharedUser"
```

---

## 4. "Kuruldu ama kasa kilitli" (beklenen davranış)

Release derlemesi **strict** anti-tamper modundadır. İmzalayan-pin
(`-PxvaultSignerPin=<64-hex>`) verilmediği sürece bulgu `SignerUnpinned`
(**degraded**) olur → kasa kilitli kalır, uygulama çalışır.

Pin'i kendi anahtarınız için üretip derlemeye verin:
```bash
./gradlew assembleRelease -PxvaultSignerPin=<SHA-256(imzalama sertifikası)>
```
Ayrıntı: `docs/MODULE_ANTI_TAMPER.md`.

**Fatal** bulgular (yalnızca şunlar süreci sonlandırır): debugger izi,
Frida/Xposed, imzalayan-pin uyuşmazlığı, `ro.debuggable=1`.

---

## 5. Hata → neden tablosu

| Hata mesajı | Neden | Çözüm |
|---|---|---|
| "Uygulama yüklenmedi" / `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | APK imzasız | Yeni CI artifact'ını kullanın (§2) veya `apksigner sign` |
| `INSTALL_FAILED_SHARED_USER_INCOMPATIBLE` | `sharedUserId=android.uid.system` + normal imza | `assembleRelease` (normal) kullanın ya da platform anahtarıyla imzalayın (§3) |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | Farklı anahtarla imzalı eski sürüm | `adb uninstall com.xfolder.secure` |
| `INSTALL_FAILED_OLDER_SDK` | Cihaz < Android 8.0 (minSdk 26) | Desteklenmiyor |
| Kuruluyor ama simge yok | `system` varyantı (gölge mod) ya da `xVaultLauncherEnabled=false` | §3; normal varyantı (`assembleRelease`) kurun |
| Uygulama açılıp hemen kapanıyor | Eski davranış: strict anti-tamper süreç-sonlandırması | **Düzeltildi** (B-2): uygulama artık açılır; **Sistem Durumu** sekmesindeki canlı kayıtlar kilit-nedenini, başlatma ve Terminal/PRoot olaylarını gösterir |

---

## 6. CI iş akışı (kullanıcı tarafından uygulanır)

`.github/workflows/main.yml` hâlâ eski (artık üretilmeyen) dosya adını
yüklüyor. Gradle tarafında geçici bir uyum kopyası bırakıldı; kalıcı çözüm
için yükleme yolunu güncelleyin:

```yaml
      - name: Upload APK
        uses: actions/upload-artifact@v4
        with:
          name: XFolder-APK
          path: app/build/outputs/apk/release/*.apk   # artık app-release.apk
```
