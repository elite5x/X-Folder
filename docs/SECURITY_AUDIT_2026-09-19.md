# X-Vault (X-Folder) — Üretim-Hazırlık Denetimi

**Tarih:** 2026-09-19 · **Kapsam:** `app/src/main/cpp` (5.598 satır C/C++),
`app/src/main/java` (52 Kotlin dosyası), `AndroidManifest.xml`, Gradle,
`.github/workflows`
**Yöntem:** Statik tarama (grep/AST-düzeyi desen analizi) + manuel kod okuma.
Dinamik analiz (fuzzing/sanitizer) bu turda YAPILMADI — aşağıda "AÇIK" olarak işaretlendi.

**Rol dağılımı:** Kıdemli Sistem Mimarı · Baş Siber Güvenlik Uzmanı ·
UI/UX Tasarımcısı · SysAdmin.

**Derleme kanıtı:**
* Güvenlik paketi (`K-1`, `Y-1`, `Y-2`, `Y-3`, `O-3`) — commit `a436755`,
  CI run **`35401290799` ✅ SUCCESS**.
* Tüm paket (güvenlik + tasarım sistemi + izole web + terminal UX +
  regresyon testleri) — commit `3d68d4d`, CI run **`35402795634` ✅ SUCCESS**
  (BoringSSL + NDK + R8 dahil, **sıfır hata**; artifact `XFolder-APK`,
  2.097.648 bayt).

> Not (şeffaflık): ilk UI derlemesi `TerminalScreen.kt` içinde eksik
> `CircleShape` import'u nedeniyle `compileReleaseKotlin` aşamasında
> düştü (`Unresolved reference`); import eklenerek giderildi ve yukarıdaki
> run ile doğrulandı.

---

## 0. Özet

| Önem | Adet | Durum |
|---|---|---|
| 🔴 KRİTİK | 2 | ✅ Düzeltildi |
| 🟠 YÜKSEK | 4 | ✅ Düzeltildi |
| 🟡 ORTA | 5 | ✅ Düzeltildi |
| 🔵 BİLGİ/TESPİT | 5 | 📝 Raporlandı |
| ⚪ TEMİZ (kanıtlı) | 9 | ✅ Doğrulandı |

---

## 1. GÜVENLİK DENETİMİ (Kripto · Sandbox · Bellek Güvenliği)

### 🔴 K-1 — OTA örnek trust anchor'ı release'e gömülü (imza bypass'ı)
* **Dosya:** `app/src/main/cpp/src/ota_trust.cpp`
* **Bulgu:** Trust-anchor listesinde **RFC 8032 TEST-1** anahtarı
  (`d75a9801…ee11a`, *herkesçe bilinen* test anahtarı) bulunuyordu ve
  `kAnchors[]` **tüm derleme varyantlarına** giriyordu. OTA paketleri
  `android.uid.system` bağlamında, platform imzasıyla, kalıcı olarak
  kurulduğundan bu, **saldırganın kendi imzaladığı bir paketi kabul
  ettirmesi** anlamına gelir (tam imza bypass'ı + kalıcı kod çalıştırma).
* **Düzeltme:** Anchor artık yalnızca `-DXV_OTA_ALLOW_EXAMPLE_ANCHOR=1` ile
  derlenir; **release'te liste BOŞTUR** → `OtaFindAnchor()` `nullptr` döner →
  `kKeyUnknown` (fail-closed). Sadece `debug` varyantı açıkça tanımı verir.
  Bkz. `cpp/CMakeLists.txt` (`option(XV_OTA_ALLOW_EXAMPLE_ANCHOR ... OFF)`) ve
  `app/build.gradle.kts` (debug CMake argümanı).
* **Doğrulama:** `XDV_OTA_ALLOW_EXAMPLE_ANCHOR` yok iken derleme "gerçek trust
  anchor YOK — OTA doğrulaması fail-closed" uyarısını basar.

### 🟠 Y-1 — PRoot bağlamaları doğrulanmadan argv'ye giriyordu (sandbox kaçışı)
* **Dosya:** `vault/desktop/GuiAppLauncher.kt`, `vault/desktop/SandboxConfig.kt`
* **Bulgu:** `config.extraBinds` **hiçbir doğrulamadan geçmeden**
  `proot -b host:konuk` argv'sine ekleniyordu. `extraBinds = listOf("/" to
  "/host")` gibi bir yapılandırma (veya ele geçirilmiş bir tercih kaydı) konuk
  tarafına **tüm host dosya sistemini** açar → konteyner/PRoot kaçışı,
  `/data/data/*` (kasa verisi, anahtarlar) okunabilir hâle gelir.
* **Düzeltme:** `SandboxConfig`'e katmanlı doğrulama eklendi:
  * `bindAllowRoots` — varsayılan `default(filesDir)` ile **`filesDir`**
    (KATI allowlist),
  * `isBindAllowed()` — mutlak yol + `..` reddi + kanonik-yol alt-ağaç
    kontrolü; allowlist boşsa `DENIED_HOST_BIND_ROOTS`
    (`/data /system /vendor /product /apex /proc /sys /dev /etc /root /sbin …`)
    reddi,
  * `isSafeGuestPath()` — konuk yolu `/` ile başlamalı, `..` içermemeli,
    ≤4096 bayt,
  * `effectiveExtraBinds` — **argv'ye yalnızca doğrulanmış çiftler girer**.
* **Doğrulama:** `GuiAppLauncher`'ın **her iki** argv kurucusu
  (`buildDistroHostArgv`, `buildDirectProotArgv`) artık `effectiveExtraBinds`
  kullanır.

### 🟠 Y-2 — X11 soketi bağlaması sınırsız host yolu kabul ediyordu
* **Dosya:** `vault/desktop/DisplayService.kt` (`DisplayEndpoint.bindArgs`)
* **Bulgu:** `bindArgs()` host soket yolunu doğrulamadan `-b host:konuk`
  üretiyordu; soket yolu değiştirilebilirse keyfî host dizini sandbox'a
  bağlanabilir.
* **Düzeltme:** `bindArgs(flag, allowRoots)` — soket yolu, verilen köklerin
  **altında değilse bağlama ÜRETİLMEZ** (boş liste). Çağıranlar
  `config.bindAllowRoots` geçirir.

### 🟠 Y-3 — Geçersiz `<service android:persistent>` + açık BootReceiver
* **Dosya:** `app/src/main/AndroidManifest.xml`
* **Bulgu 1:** `android:persistent` **yalnızca `<application>`** düğümünde
  tanımlıdır; serviste yok sayılır → yanlış güvenlik beklentisi + derleme
  uyarısı. **Kaldırıldı.**
* **Bulgu 2:** `BootReceiver` `exported=true` idi. `BOOT_COMPLETED` /
  `LOCKED_BOOT_COMPLETED` **korunan** sistem yayınlarıdır; `exported=false`
  ile de alınır. `exported=true` yalnızca saldırı yüzeyini büyütür.
  **`false` yapıldı.**
* Ayrıca `.apk` kurulumu: `sharedUserId="android.uid.system"` → APK'nın
  **platform anahtarıyla** imzalanması zorunlu; aksi hâlde
  `INSTALL_FAILED_SHARED_USER_INCOMPATIBLE` alınır (bkz. Bölüm 4).

### 🟡 O-1 — `memcmp` ile anahtar-kimliği karşılaştırması
* **Dosya:** `app/src/main/cpp/src/jni_vault.cpp:262-264`
* **Bulgu:** `alias_len` + `memcmp` ile alias doğrulanır. Karşılaştırılan veri
  **gizli değildir** (key alias = genel tanımlayıcı) ve uzunluk önce
  karşılaştırıldığı için erken-çıkış bilgi sızdırmaz. **Kabul edilen risk**;
  sabit-zamanlı karşılaştırmaya geçiş opsiyoneldir.

### 🟡 O-2 — GCM etiketi (tag) karşılaştırması JCA'ya devredilmiş
* **Dosya:** `app/src/main/cpp/src/aes_gcm_jni_fallback.cpp`
* **Bulgu/Doğrulama:** Tag doğrulaması **JCA `Cipher.doFinal`** üzerinden
  yapılır; yani karşılaştırma platformun sabit-zamanlı implementasyonundadır.
  Bayraklar (`sealRo`/`strongbox`) XVF1 başlığında bütünlük korumalıdır.

### ⚪ Temiz çıkan alanlar (kanıtlı)

| Kontrol | Kanıt |
|---|---|
| Tehlikeli C fonksiyonları (`strcpy`/`strcat`/`sprintf`/`alloca`/`gets`) | **0 kullanım** |
| `GetStringUTFChars` ↔ `ReleaseStringUTFChars` | 1:1 (anti_tamper, jni_utils, pty_bridge) |
| `GetPrimitiveArrayCritical` kritik bölgesi | İçinde **JNI çağrısı yok** (saf `XvfSerialize`), hemen `ReleasePrimitiveArrayCritical` |
| Bayt dizisi okuma | `GetByteArrayRegion` (kopyalayıcı, sınır kontrolü) — `GetByteArrayElements` yok |
| JNI yerel referansları | `FindClass`/`GetObjectClass` → `DeleteLocalRef` eşleşmeli; sınıf önbellekleri `call_once` |
| PTY fd/pid döngüsü | `ErasePid` + SIGHUP→SIGKILL→`waitpid`→`close` (zombi/descriptor sızıntısı yok) |
| Ed25519 doğrulaması | BoringSSL `ED25519_verify`; API 33+ JCA fallback; **fail-closed** `kKeyUnknown` |
| OTA başlık ayrıştırma | `ota_crypto`'da tüm `memcpy`'ler önceden sınır kontrolünden geçer |
| Bildirim/servis dışa açıklığı | Servisler `exported=false`; FGS `specialUse` + alt-tür beyanı |
| `anti_tamper_scan` | `readdir` döngüsünde **tavan** (`seen < 4096`), `snprintf` kullanımı |

### 🔵 B-1 — RSA-4096 kullanımı: **kod tabanında YOK**
* **Bulgu:** `grep -rn "RSA\|4096"` taramasında RSA imza doğrulaması
  bulunamadı; 4096 yalnızca **tampon boyutu sabiti** olarak geçiyor.
  Projenin OTA/vault kriptografisi **Ed25519 + AES-256-GCM** üzerinedir.
* **Sonuç:** "RSA-4096 doğrulaması" maddesi **mevcut mimaride karşılıksızdır**
  (uygulanacak bir RSA yolu yok). Eğer RSA-4096 sizin şartnamenizde zorunluysa
  bu bir **mimari ekleme** işidir (yeni anahtar türü + OTA zarf alanı) ve ayrı
  bir iş kalemi olarak planlanmalıdır — bu turda **yapılmadı**.

---

## 2. MİMARİ KARARLILIK (Manifest · Gradle · Sızıntılar · İstisnalar)

### 🟡 O-3 — `startForeground()` korumasız (çökme adayı)
* **Dosya:** `service/XFolderCoreService.kt:onCreate`
* **Bulgu:** Android 12+ arka-plan FGS kısıtları veya bildirim izni
  eksikliğinde `startForeground` **istisna fırlatır**; kalıcı çekirdek
  servis çöker.
* **Düzeltme:** `try/catch` + `Log.e`; hata durumunda servis ayakta kalır
  (`START_STICKY`).

### 🟡 O-4 — `startForegroundService` korumasız
* **Dosya:** `receiver/BootReceiver.kt`
* **Düzeltme:** Eylem beyaz-listesi + `try/catch`; istisna sistem-UID
  sürecini düşüremez.

### 🔴 K-2 — Uygulama HİÇ KURULAMIYORDU (üçlü kurulum engeli)
* **Kullanıcı bildirimi:** "uygulama yüklenmedi diyor".
* **Bulgu 1 (KRİTİK):** `signingConfig` **kasıtlı olarak boş** bırakılmıştı →
  artifact `app-release-unsigned.apk`; Android imzasız APK'yı kurmaz:
  `INSTALL_PARSE_FAILED_NO_CERTIFICATES`.
* **Bulgu 2 (KRİTİK):** Manifestte `android:sharedUserId="android.uid.system"`
  vardı → normal (debug/CI) anahtarla imzalanan APK'da
  `INSTALL_FAILED_SHARED_USER_INCOMPATIBLE`; yalnızca AOSP **platform
  anahtarıyla** imzalı APK kurulabilir.
* **Bulgu 3 (YÜKSEK):** Kod tabanında **hiç `LAUNCHER` girişi yoktu** (tüm
  aktiviteler `exported=false`) → kurulsa bile menüde simge yok, açılacak
  bileşen bulunamaz.
* **Düzeltme:**
  * İmzalama: release artık **imzalı** üretilir; `keystore.properties`/
    ortam değişkenleriyle üretim anahtarı, yoksa **debug anahtarına
    güvenli geri düşüş** (APK yine İMZALI ve kurulabilir kalır).
  * `sharedUserId` + `android:persistent` → `src/system/AndroidManifest.xml`
    kaplamasına taşındı; yalnızca `./gradlew assembleSystem` varyantında
    etkin (normal varyantlar platform anahtarı gerektirmez).
  * `activity-alias` `.VaultLauncher` → `GuiDesktopActivity` eklendi
    (hedef aktivite `exported=false` kalır); `system` varyantında
    `xVaultLauncherEnabled=false` ile gölge mod korunur.
  * Kurulum kılavuzu: `docs/INSTALL.md` (hata→neden tablosu dâhil).
* **Kanıt (CI run `35443419965`, BUILD SUCCESSFUL):** paketlenmiş APK üzerinde
  `aliasLegacyReleaseApk` görevinin bastığı `XVAULT_APK_EVIDENCE` satırları:
  * `apksigner_exit=0` + `Verifies` + `v2 scheme: true` → **imzalı**,
  * `launchable-activity: name='com.xfolder.secure.ui.LauncherActivity'` →
    menü girişi **var**,
  * `sharedUserId=yok` → normal cihazda **kurulabilir**.
  * Ayrıca `manifest| …name="android.intent.category.LAUNCHER"` satırı
    paketlenmiş manifestte doğrulandı.

### 🔴 B-2 — AÇILIŞ ÇÖKMESİ (strict anti-tamper süreç-sonlandırması)
* **Kök neden:** `AntiTamperManager.ensureStarted()` eskiden release'te
  `strict=true` gönderiyordu; native taraf FATAL bulguda **`_exit(1)`** ile
  tüm süreci sonlandırıyordu. Root/özel-ROM göstergesi ya da yanlış-pozitif
  bir bulgu → uygulama **açılmadan** ölüyordu ("açılınca kapanıyor" sınıfı).
* **Düzeltme (fail-safe):**
  * `processExitOnFatal` parametresi eklendi; varsayılan
    `BuildConfig.TAMPER_EXIT_ON_FATAL` = **false** → bulgular mandallanır,
    **kasa-kapısı** (fail-closed) kilitlenir, uygulama açılır ve durumu
    **Sistem Durumu** ekranında gösterir.
  * Sertleştirilmiş dağıtım istenirse: `./gradlew assembleRelease
    -PxvaultTamperExitOnFatal=true` (davranış eski haline döner).
  * `BootDiagnostics`: her başlatma adımı tek tek yürütülür; hata olsa bile
    akış kesilmez; yakalanmayan istisnalar `files/diag/last_crash.txt`'e
    yazılır (önceki handler korunur).
* **Yeni sanallaştırma katmanı:** `vault/virt/` — AVF/pKVM ölçümü
  (`AndroidVirtProbe`, yansıma-temelli, çökmesiz), saf politika
  (`EngineSelectionPolicy` — test kapsamında), pVM motoru
  (`AvfEngine`/`AvfReflection`) ve PRoot fallback (`ProotEngine`);
  hepsi `HybridVirtualizationEngine` altında StateFlow/SharedFlow ile
  yayınlanır. Payload yoksa pVM **dürüstçe** Unavailable döner ve PRoot'a
  düşülür (sessiz başarısızlık yok). Ayrıntı: `docs/MODULE_VIRTUALIZATION.md`.
* **Derleme kanıtı:** CI run **`35444772126` ✅ SUCCESS** — `BUILD SUCCESSFUL
  in 5m 31s`; APK 2.467.656 B (sha256 `2568d268…`), `apksigner Verifies (v2)`,
  `launchable-activity: …ui.LauncherActivity`, `sharedUserId=yok`.
  Testler: `EngineSelectionPolicyTest` (karar matrisi), `BootLogTest`.


### 🔴 B-3 — SAMSUNG DEVICE CARE "10+ ÇÖKME" ZİNCİRİ (çoklu-süreç + FGS tipi + ana-iş-parçacığı)
* **Kullanıcı kanıtı:** One UI Device Care — "Bu uygulama geçen hafta 10'dan
  fazla çöktü" + derin-uyku önerisi; günlük pil %74.
* **Kök nedenler (tamamı giderildi):**
  1. `XFolderCoreService` manifest'te `foregroundServiceType="specialUse"`
     bildirdiği hâlde **2-parametreli** `startForeground` çağırıyordu →
     Android 14'te `MissingForegroundServiceTypeException` (süreç çökmesi).
  2. `:xfolder_core` + `:xfolder_crypto` süreçleri Application.onCreate'ı
     tekrar çalıştırıyor → native anti-tamper taraması ×3, sanallaştırma
     ölçümü ×3, servis yeniden-başlatma döngüsü (pil + çökme yüzeyi).
  3. Native `g_strict` varsayılanı `true`: `nativeInit`'ten önce tetiklenen
     her yol `_exit(1)` riski taşıyordu.
  4. Ağır native tarama ana iş parçacığında (ANR sınıfı).
* **Düzeltmeler:**
  * Tip-düzeltilmiş FGS çağrısı (API 29+ `FOREGROUND_SERVICE_TYPE_SPECIAL_USE`).
  * `BootScope` (saf, testli): ağır başlatma **yalnızca ana süreç**; ikincil
    süreçler çökme-yakalayıcı + tembel-bootstrap.
  * `g_strict{false}` (fail-safe varsayım; `nativeInit` ile opt-in).
  * onCreate **sıfır riskli iş**: anti-tamper/motor/servis arka planda.
  * `LauncherActivity`/`MainActivity` runCatching + Güvenli-Mod düşüşü.
  * `BatteryOptimizationHelper` + saf `BatteryPolicy` + manifest izni:
    kullanıcıya "Kısıtlamasız batarya" diyaloğu (Sistem Durumu ekranı).
* **Testler:** `BootScopeTest`, `BatteryPolicyTest`.
* **Derleme kanıtı:** CI run **`35451761064` ✅ SUCCESS** — `BUILD SUCCESSFUL
  in 5m 3s`; APK 2.472.476 B (sha256 `c0f9b067…`), `apksigner Verifies (v2)`,
  launcher ✓, `sharedUserId=yok`.


### 🔴 B-4 — ÇÖKME KANITSIZLIĞI (native sinyaller kayıpsız + Launcher yolu ölümlü)
* **Kullanıcı bildirimi:** Batarya kısıtı kaldırıldı; uygulama "hâlâ çöküyor".
* **Kök nedenler:**
  1. Native ölümler (SIGABRT/SIGBUS/SIGILL/SIGFPE) Java
     UncaughtExceptionHandler'a ULAŞMAZ → `last_crash.txt` boş kalır,
     teşhis imkânsız.
  2. `GuiDesktopActivity` (Launcher'ın açtığı ilk ekran) korumasızdı:
     burada çöken her istisna süreci öldürüyordu → kullanıcı güvenli moda
     hiç ulaşamıyordu.
* **Düzeltmeler:**
  * `crash_capture.cpp` (+CMake): async-signal-safe handler →
    `files/diag/last_native_crash.txt` (sinyal/addr/pid); SIGSEGV/SIGQUIT
    bilinçli hariç (ART sahipliği); önceki handler'a devir + re-raise.
  * `NativeCrashCapture` (Kotlin köprüsü; kütüphane yoksa sessiz false).
  * `AntiTamperManager` yükleme sonrası handler'ları kurar.
  * `GuiDesktopActivity`: `setContent` runCatching + düz-View güvenli mod
    ("Sistem Durumunu aç" / "Yeniden dene") + kayıt.
  * `BootDiagnostics.composeCrashReport` (saf, testli) + Sistem Durumu
    **Paylaş** düğmesi (ACTION_SEND).
* **Testler:** `CrashReportTest`.
* **Derleme kanıtı:** CI run **`35637783432` ✅ SUCCESS** — `BUILD
  SUCCESSFUL in 6m 21s`; APK 2.472.420 B (sha256 `017a7efd…`), Verifies (v2).


### ⚪ Temiz (kanıtlı)
* `!!`, `runBlocking`, `Thread.sleep`, sızan `Handler`/`Timer` — **0 kullanım**
* Riske açık `lateinit` yok (tek kullanım `MainActivity.binding`, `onCreate`'te atanır)
* `ViewModel.onCleared` PTY oturumunu kapatıyor (fd + pid temizliği)
* Gradle bellek sınırları: `-Xmx4g -XX:+UseG1GC`, Kotlin daemon `-Xmx2g`
* `lint { checkReleaseBuilds = false }` → runner OOM'u engellendi

---

## 3. UI/UX (Tasarım Sistemi · Terminal · İzole Web)

### 🟠 Y-UX-1 — Tasarım sistemi yoktu (ham `MaterialTheme {}`)
* **Dosya:** `ui/theme/XTheme.kt` **(YENİ)**
* **Bulgu:** Ekranlar varsayılan M3 paletini kullanıyordu; `themes.xml`'deki
  "siber-siyah + neon" kimliği Compose tarafına taşınmamıştı. Tutarlılık yok,
  ham hex kodları ekranlara dağılmış durumda.
* **Düzeltme:** `XPalette` (Void/Surface/Neon/Success/Warning/Danger…),
  `XSpace` (4dp ızgara), `XRadius`, `XTerminalType`, tipografi ve şekil
  setleri; `XFolderTheme` kökte **bir kez** uygulanır
  (`GuiDesktopActivity`).

### 🟠 Y-UX-2 — Gömülü, izlemesiz web motoru yoktu
* **Dosya:** `vault/web/IsolatedWebPane.kt` **(YENİ)**
* **Düzeltme:** WebView tabanlı izole görüntüleyici — uçbirim/sandbox'tan
  **bağımsız** çalışır:
  * **İzolasyon:** `allowFileAccess=false`, `allowContentAccess=false`
    (kasa dosyalarına `file://` erişimi imkânsız), yalnızca `https://` +
    `about:blank` şemaları; `http/javascript/data/intent` **bloklu**.
  * **İzleme yok:** `LOAD_NO_CACHE`, çerezler red, üçüncü-taraf çerez kapalı,
    WebView hata ayıklaması kapalı, çıkışta çerezler temizlenir; bilinen
    izleyici alan adları (analytics/ad/crash-reporter) **ağ katmanında
    kesilir** ve sayacı kullanıcıya gösterilir.
  * **JS varsayılan KAPALI** (açıldığında DOM depolaması yine kapalı).
  * **Çökme dayanıklılığı:** `onRenderProcessGone` → `true` (uygulama çökmez,
    izole alan durumu gösterilir).
* **Bağlantı:** `VaultWindowManager` alt çubuğuna **"Web" sekmesi** eklendi.

### 🟡 O-UX-1 — Terminal durum göstergesi zayıftı
* **Dosya:** `terminal/ui/TerminalScreen.kt`
* **Düzeltme:** `StatusIndicator` (renkli nokta + etiket). Renk tek başına
  anlam taşımaz (erişilebilirlik): başlatılıyor/çalışıyor/hata/çıkış.

### 🟡 O-UX-2 — Kısayol çubuğu yetersizdi
* **Dosya:** `terminal/ui/QuickKeyBar.kt`
* **Düzeltme:** `^C` (ETX), `^D` (EOT), `^Z` (SUB), `Home`/`End`,
  `/` ve `-` tuşları eklendi (toplam 18 tuş, yatay kaydırmalı).

### 🟡 O-UX-3 — İzole alana tek-tık erişim yoktu
* **Düzeltme:** Uçbirim başlığına ve kısayol çubuğuna **"İzole Alan"**
  eylemi eklendi → tek dokunuşla sandbox/masaüstü sekmesine geçiş
  (`TerminalScreen.onOpenIsolatedArea` yuvası; `VaultWindowManager` bağlar).

### 🔵 B-2 — Kullanılmayan `TerminalPlaceholder`
* **Dosya:** `vault/desktop/ui/TerminalSlot.kt` — artık gerçek `TerminalScreen`
  bağlı olduğundan ölü kod; bu turda **kaldırılmadı** (API yüzeyini daraltmak
  ayrı bir temizlik işi).

---

## 4. AÇIK KALAN İŞLER (üretim öncesi)

| # | İş | Neden açık |
|---|---|---|
| A-1 | **Üretim** anahtarıyla imzalama (`keystore.properties`) + `apksigner verify` | Çözüm uygulandı (debug anahtarına geri düşüşle kurulabilirlik sağlandı); üretim anahtarı sır olarak verilmedi |
| A-2 | Gerçek OTA trust anchor'larının üretimi (`XV_OTA_PROD_KEYS`) | Dağıtım anahtarı gerektirir (fail-closed şu an) |
| A-3 | RSA-4096 yolu (şartname zorunluysa) | Mimari ekleme — B-1 |
| A-4 | Dinamik analiz: ASan/Valgrind, fuzzing (OTA/XvfParse) | Emülatör/sanitizer koşumu gerekir |
| A-5 | WebView'ün `<queries>`/ağ izinleriyle sertleştirilmesi, içerik filtresi | Ürün kararı bekliyor |
| A-6 | `.github/workflows` düzenlemeleri | Ajanın `workflows` izni yok — **kullanıcı uygular** |

---

## 5. SOĞUK ÇALIŞTIRMA NOTU

Derleme zinciri: `Gradle 9.7.1 · AGP · JDK 17 · NDK/CMake (BoringSSL + XVF)`.
Bellek sınırları runner OOM'unu engellemek için sabitlendi; `lint` release'te
kapatıldı (`checkReleaseBuilds = false`) çünkü R8+lint aynı anda 8 GB runner'ı
tüketiyordu.
