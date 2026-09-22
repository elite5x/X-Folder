# X-Vault — Yalıtım Stratejisi Karar Kaydı (AVF sonrası mimari)

> Kıdemli Sistem Mimarı / Kernel Güvenlik kararı. Tarih: 2026-09-22.
> Tetikleyici: kullanıcının AVF erişim-gerçeği tespiti + "WhatsApp Crypt14
> gibi, cihaz ele geçirilse bile veri güvende kalan, Android 7-uyumlu
> bir sisteme" duyulan ihtiyaç.

## 0. AVF gerçeklik kontrolü (düzeltme + onay)

* **Doğru olan kısmın onayı:** AVF'nin *korunan pVM* yolu fiilen çok dar:
  yalnızca pKVM'li cihazlar (Pixel 8+ sınıfı), payload hattı ağır, aygıt
  kapsamı %1'ler mertebesinde. Ürün temeli buna kurULAMAZ.
* **Teknik düzeltme (kayıt amaçlı):** AVF genel Java API'si (API 34+,
  `android.system.virtualmachine.*`) *üçüncü-taraf uygulamalara da
  açıktır* — kesin "system-app-only" değildir; korumalı pVM yeteneği
  cihaz-donanımına (pKVM) bağlıdır. Bizim `AndroidVirtProbe` zaten bunu
  ölçer ve desteklemeyen cihazda PRoot'a düşer.
* **KARAR:** AVF, mevcut `virt/` katmanında **fırsatçı hızlı-yol** olarak
  KALIR (Pixel 8+ sınıfında otomatik devreye girer); **temel mimari
  AVF'ye bağlanmaz.** Politika kodu değişmeden doğru davranır.

## 1. Gereksinim → ürüne çeviri

| İstek | Ürün karşılığı |
|---|---|
| "Ana kernel açıklarından çok az etkilenmeli" | Çekirdeğe **ulaşılabilir syscall yüzeyini küçültmek** (seccomp-BPF allowlist) + ana süreci riskli işlerden soyutlamak + parse işlerini `isolatedProcess`'e taşımak |
| "WhatsApp Crypt14 gibi cihaz sızsa da veri güvenli" | **Uygulama-katmanı uçtan-uca kripto**: parola-türetilmiş anahtar (PBKDF2-HMAC-SHA256, hiç saklanmaz) + AES-256-GCM; Keystore/TEE yalnızca *kolaylık* anahtarı |
| "Android 7'ye kadar kurulabilsin" tarzı geniş uyum | Temel katman API 26+ (mevcut minSdk); hiçbir yalıtım özelliği çekirdek sürümüne/kök iznine bağlı değil |
| "Kendi kendini güvenli şekilde yamalaması" | Konuk rootfs (Alpine) kendi paket seti + OTA anchor doğrulaması (mevcut `vault/ota`); host kalıntısı olmadan güncellenir |

## 2. Aday sistem/framework karşılaştırması

| Aday | Yalıtım gücü | Cihaz kapsamı | Maliyet/karmaşıklık | Karar |
|---|---|---|---|---|
| **AVF/pKVM (pVM)** | Donanım-destekli (en güçlü) | Çok dar (Pixel 8+) | Payload hattı ağır | **Fırsatçı** (mevcut `AvfEngine`) |
| **QEMU-TCG tam-sistem** | Yazılım-sınırı (softmmu) | Tam | Perf. katastrofik (mobil) | **Reddedildi** |
| **PRoot + seccomp-BPF** | Kullanıcı-uzayı + syscall-allowlist | **Tam (API 26+)** | Düşük (mevcut PTY/PRoot) | **TEMEL — bu turda sertleştirildi** |
| **isolatedProcess servisleri** | OS-uygulamalı (uid/seccomp/SELinux `isolated_app`) | Tam (API 26+) | Düşük-orta | **Yol haritası (L3)** — parse/staging |
| **WASM (wasm3/WAMR) mikro-sandbox** | Dil-düzeyi bellek-güvenliği | Tam | Orta | **Yol haritası** — untrusted parser |
| **Uçtan-uca kripto (Crypt14 modeli)** | Kernel'den *bağımsız* gizlilik | Tam | Düşük | **TEMEL — bu turda eklendi (L1)** |

## 3. KARAR — Katmanlı "Secure Enclave" mimarisi

```
L1  UYGULAMA-KATMANI E2E KRİPTO (kernel'den bağımsız)          ← YENİ
    Parola → PBKDF2-HMAC-SHA256 (210k/600k) → AES-256-GCM
    Parola HİÇBİR YERE YAZILMAZ → root/kernel sızsa bile at-rest veri güvenli
    + Kolaylık anahtarı: TEE/StrongBox sarmalı DEK (mevcut KeystoreManager)
    Kod: vault/crypto/PassphraseKdf.kt (+ mevcut VaultCrypto/aes_gcm)

L2  ÇEKİRDEK SALDIRI-YÜZEYİ DARALTMA                           ← YENİ
    İzole-alan kabuğu seccomp-BPF allowlist'iyle çalışır:
    ptrace/mount/bpf/process_vm/userfaultfd/keyctl… çekirdeğe ULAŞAMAZ
    Ağ: varsayılan AĞSIZ (socket/connect → EPERM)
    PR_SET_NO_NEW_PRIVS → setuid-baslı ayrıcalık zincirleri kapalı
    Kod: cpp/src/seccomp_policy.cpp (XV_SECCOMP / XV_SECCOMP_NET)

L3  OS-UYGULAMALI YALITIM (L3.1 ŞİPŞENDİ 2026-09-22)
    vault/parser/IsolatedParserService (isolatedProcess=true, exported=false,
    Messenger protokolü; runCatching → fail-closed yanıt)
    vault/parser/FileTypeSniffer + ParserPolicy (saf mantık + testler)

L2 NOTU (2026-09-22): seccomp politikasına KAPILI tek istisna eklendi —
    XV_SECCOMP_PTRACE=1 (yalnız PRoot izleyici; ptrace olmadan proot
    çalışamaz). process_vm_*/mount/bpf/userfaultfd/ağ HÂLÂ engelli;
    kapı yalnız izole-alan kabuk argv'sinde açık, diğer yollarda kapalı.

L4  FİRSATÇI DONANIM YALITIMI
    AVF/pKVM pVM (Pixel 8+ sınıfı) — mevcut HybridVirtualizationEngine
    otomatik seçer; yoksa L2'ye (PRoot) düşer. Politika zaten güvenli.

SAVUNMA-DERİNLİĞİ (mevcut, değişmedi)
    NDK anti-tamper (mandal + bekçi, strict opt-in), imza-pini,
    OTA fail-closed anchor'ları, PRoot bind-allowlist (Y-1/Y-2 yamaları)
```

## 4. Bu turda kodlananlar

> **GÜNCELLEME (aynı gün, ikinci tur):** L1 artık **dosya-formatı
> seviyesinde** de bağlı — `RecoveryEnvelope` (`.rec` yan-dosyası):
> * `RecoveryEnvelope.create/unwrap`: DEK ikinci kez **parola-türetilmiş**
>   anahtarla sarılır (PBKDF2-HMAC-SHA256 + AES-256-GCM, AAD=kasa-dosya-adı
>   → zarf başka dosyaya taşınamaz, kurcalama/yanlış-parola ayrımı yok).
> * `VaultCrypto.extractDekParts` + `rekeyWithRecovery`: Keystore KAYBINDA
>   (cihaz değişimi) parola → DEK → **güncel cihaz KEK'iyle** yeniden sarma;
>   XVF1 yük baytlarına dokunulmaz (aynı DEK), çıktı kendi doğrulayıcıyla
>   kesinleştirilir (fail-closed). Crypt14 taşınabilirlik garantisi.
> * `VaultFileRepository`: `enableRecoveryPassphrase` / `disableRecoveryPassphrase`
>   / `hasRecoveryEnvelope` / `verifyRecoveryPassphrase` (sabit-zamanlı)
>   / `restoreWithRecoveryPassphrase` (atomik tmp→rename).
> * Test: `RecoveryEnvelopeTest` (roundtrip, yanlış-parola, kurcalama,
>   AAD-uyuşmazlığı, kesik-zarf, politika redleri, rastgele-tuz).

## 4a. İlk turda kodlananlar

| Parça | Dosya | Test |
|---|---|---|
| L1 parola-KDF politikası + türetme | `vault/crypto/PassphraseKdf.kt` | `PassphraseKdfTest` (determinizm, tuz-duyarlığı, politika redleri) |
| L2 seccomp-BPF allowlist (C) | `cpp/src/seccomp_policy.cpp` + `pty_bridge` çocuk kancası | Cihazda doğrulama: `adb shell strace -p <pid>` izsiz; kabukta `ptrace`/`mount` → EPERM |
| Env bayrakları (ağsız varsayılan) | `PtySession.defaultShellSpec` | — |

## 5. Yol haritası (öncelik sırası)

1. **L1 entegrasyonu:** `VaultFileRepository`'de "kurtarma-parolası" ikinci
   sarmalı (FORMAT v2 alanı: PBKDF2 tuz + tur + GCM sarılmış DEK kopyası) —
   format v1 ile geriye-dönük uyumlu okuma.
2. **L3.1 ✅ (2026-09-22):** `vault/parser/IsolatedParserService`
   (isolatedProcess; Messenger; tür-sniff + politika + testler).
   **L3.2 (sıradaki):** ParcelFileDescriptor akışı (>256 KB),
   FileManager önizleme bağlantısı, AIDL'ye geçiş (gerekirse).
3. **WASM parser** — **değerlendirildi, ERTELENDİ (2026-09-22; §8):**
   bugünkü tehdit modelinde boşluk yok (L3.1/L3.2 shipped). Aday:
   **Chicory** (saf-JVM, JNI'siz); WAMR yedek. Tetikleyici: eklenti
   ekosistemi / manifest-karmaşıklığı patlaması.
4. **`XV_SECCOMP_NET=1` ✅ (2026-09-22):** Sistem Durumu → "Geliştirici
   Kabuğu (Ağ — opt-in)" anahtarı; kalıcı (TerminalPrefs), varsayılan
   KAPALI, yalnız YENİ oturumlara düşer; mount/bpf/process_vm engelleri
   sürer. Sözleşme testi: TerminalInputTest.
5. AVF payload hattı (Microdroid payload APK) — yalnızca fırsatçı tier.

## 6. Yanıtın özeti (kullanıcı sorusuna)

> **"AVF yerine en iyi sistem/framework nedir?"**
> Tek bir büyülü framework yok; doğru cevap **katmanlı savunma**:
> * Gizlilik için **uçtan-uca uygulama-kriptosu** (Crypt14 modeli) —
>   kernel'den bağımsız tek gerçek garanti.
> * Süreç yalıtımı için **PRoot + seccomp-BPF** (her cihazda, API 26+).
> * OS-dışı yalıtım için **isolatedProcess/WASM** (parse yüzeyleri).
> * AVF yalnızca **destekleyen cihazda otomatik bonus** (kod zaten hazır).
> WhatsApp'ın Android 7 hikâyesinin sırrı da budur: yalıtımı **çekirdekten
> değil, kriptodan** kurar. X-Vault artık aynı ilke üzerine oturuyor.

---

## 7. Durum güncellemesi (2026-09-22 — L3.1 şipşend)

| Katman | Durum |
|---|---|
| L1 kripto | ✅ + kurtarma zarfı (`.xvf1.rec`) + **UI kartı** (run `35704750003`) |
| L2 seccomp | ✅ + kapılı ptrace istisnası (PRoot izleyici; env `XV_SECCOMP_PTRACE=1`) |
| L3.1 izole-ayrıştırıcı | ✅ **bu turda**: `FileTypeSniffer` (PNG/JPEG/GIF/BMP/WEBP/PDF/ZIP/TEXT, boyut okuma) + `ParserPolicy` (256 KB snapshot sınırı, MIME allowlist) + `IsolatedParserService` (isolatedProcess, Messenger, fail-closed) + manifest |
| L3.2 akış + önizleme | ✅ **2026-09-22**: `MSG_PARSE_STREAM` (PFD boru, ilk 256 KB), `IsolatedParserClient` (ana-süreç; 8s/10s zaman-aşımı), Dosyalar ekranında **Önizle** + sonuç diyaloğu — run `35709281612` |
| WASM | **Erteleme kararı** (§8): boşluk yok; aday Chicory |
| Ağlı geliştirici kabuğu | ✅ **2026-09-22**: opt-in anahtar (Sistem Durumu), kalıcı, yalnız yeni oturum — run `35712501903` |
| L4 AVF/pKVM | ✅ otomatik-fırsatçı (mevcut) |

---

## 8. WASM değerlendirmesi — KARAR: ERTELE (2026-09-22)

**Soru:** vault/OTA manifest ayrıştırması WASM yorumlayıcısı içine alınmalı mı
(L3'e alternatif/ek)?

**Tehdit-modeli boşluğu analizi:**

| Yüzey | Bugünkü koruma | WASM'in eklediği |
|---|---|---|
| Kasa/OTA manifest parse | Ana süreç, kendi formatımız (XVR1); girdi=şifreli-blob ÇÖZÜMÜ sonrası yapısal alanlar; L1 GCM bütünlüğü | Yorumlayıcı-sınırlı bellek (kernel-vuln yüzeyini azaltır) |
| Rastgele kullanıcı dosyası snif | **L3.1/L3.2 isolatedProcess (SHIPPED)** — OS: 0 izin, 0 ağ, dizin yok | Aynı garantinin süreç-içi ikonu; **yeni boşluk YOK** |

**Sonuç:** Şipşen L3.1/L3.2, parse-yüzeyi tehdidini OS-seviyesinde zaten
kapattı. WASM bugün bir boşluğu kapatmıyor; maliyeti ise gerçek:
yeni bağımlılık + (yerli-çözümde) yeni JNI/FFI saldırı-yüzeyi + APK boyutu +
bakım.

**Aday karşılaştırması (2026-09 araştırması):**

| Runtime | Boyut/maliyet | Android uyumu | Not |
|---|---|---|---|
| **Chicory** (saf Java, Apache-2.0) | JAR bağımlılığı, **JNI yok**; yorumlayıcı ~yerli %5-10, AOT modülü %30-50; soğuk-başlama ~20-100 ms | API 28+ bildirilen (bizim minSdk 26 — **benimseme-öncesi doğrulanmalı**) | Yetenek-modeli `HostFunction` → X-Vault'un kapı-gate felsefesiyle birebir; WASI-dosya-sistemi KAPALI tutulabilir |
| **WAMR** (C, Apache-2.0) | Çekirdek yorumlayıcı ~56-59 KB (MCU ölçümü; ARM64'te birkaç yüz KB .so) + NDK/JNI yüzeyi | NDK ile yerleşik; W3C MVP tam | Yerli yüzey = yeni saldırı alanı; yalnız boyut/verim kritikse |
| wasmtime (Rust) | Çok MB'lar; JIT/W^X | Android'de ağır | ELendi |
| GraalWasm | GraalVM ister | Android'e uygun değil | Elendi |

**KARAR:** WASM **şimdi benimsenmez**; **Chicory** benimseme-öncesi aday
olarak kaydedilir (yerli yüzey sıfır + yetenek-modeli). Yeniden
değerlendirme TETİKLEYİCİLERİ:
1. Kullanıcı-sağlanan ayrıştırıcı/eklenti ekosistemi (güvenilmeyen KOD
   çalıştırma ihtiyacı — isolatedProcess yetmez, kod-yalıtımı gerekir);
2. XVR1/OTA manifest formatının yorumlayıcı-sınırı gerektiren karmaşıklığa
   ulşaması;
3. Chicory'nin minSdk 26 desteğinin doğrulanması (API 28+ ise 26-27 için
   feature-flag'li düşüş).

Benimsenirse KABUL ölçütleri: WASI dosya-sistemi/saat KAPALI; yalnız
beyaz-liste `HostFunction` köprüleri; modül-sha256 pinli; bellek-tavanı;
ana-süreç zaman-aşımı + runCatching (L3.1'deki fail-closed modeli).
