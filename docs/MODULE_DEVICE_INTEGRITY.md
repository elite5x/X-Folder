# Modül — Cihaz Bütünlüğü / Anti-Tamper Kanıtı (Device Integrity Evidence)

Amaç: X-Folder'ın "cihaz kurcalanmış mı?" sorusuna **sağlam (donanım-destekli,
sahtelenemez) kanıtla** cevap vermesi. Yazılım tabanlı `su`/Magisk/KernelSU
taramaları ( `/proc`, `/maps`, dosya kalıntısı) **YUMUŞAK** kanıttır: temiz bir
cihazda yanlış-pozitif verebilir, kurcalanmış bir cihazda gizlenebilir. Bu modül
o sezgileri **bastıran/düşüren** donanım kanıtlarını tanımlar.

Üç kanıt kaynağı:

| Kaynak | Durum | Doğrulama |
|---|---|---|
| **AVB / Android Key Attestation** | ✅ UYGULANDI + bağlandı | host-testli (native), cihaz-testi BEKLİYOR |
| **Play Integrity** | 📄 ENTEGRASYON TALİMATI (uygulanmadı) | arka-uc (backend) + Google bulut projesi gerekir |
| **Knox eFuse / Knox Attestation** | 📄 ENTEGRASYON TALİMATI (uygulanmadı) | Samsung Knox SDK + lisans anahtarı gerekir |

---

## 1) AVB / Android Key Attestation — UYGULANDI

TEE/StrongBox tarafından imzalanan anahtar-attestation zincirinin yaprağında
gömülü `RootOfTrust` bloğu, cihazın **gerçek AVB (verified boot) durumunu** ve
**bootloader kilidini** verir. Bu değerler uygulama katmanında sahtelenemez
(donanım imzalı sertifika zinciri).

### Native (host-testli)
- `app/src/main/cpp/include/xvault/key_attestation.h` — `KeyAttestationInfo`,
  `kBoot*` / `kSec*` sabitleri, `ParseKeyAttestationExtension`.
- `app/src/main/cpp/src/key_attestation.cpp` — şekil-tabanlı DER ayrıştırıcı:
  `getExtensionValue` dış OCTET STRING sarmalını açar, `[704] EXPLICIT` ve
  özyinelemeli yapısal etiketleri iner, RootOfTrust'u ilk-3-alan
  `[OCTET STRING, BOOLEAN, ENUMERATED]` eşleşmesiyle bulur (v3+ `verifiedBootHash`
  sondamasını tolere eder). Güvenlik seviyeleri başlığın ilk 4 alanından
  (INTEGER|ENUMERATED) okunur. Çöp/boş/kesik girdide **güvenli** düşer
  (verifiedBootState=UNKNOWN, çökme yok).
- `app/src/main/cpp/src/jni_key_attestation.cpp` —
  `Java_com_xfolder_secure_vault_tamper_KeyAttestation_nativeParseKeyAttestation`
  → `int[6]{parsed, rootOfTrustPresent, verifiedBootState, deviceLocked,
  attestationSecurityLevel, keymasterSecurityLevel}`.
- `app/src/main/cpp/CMakeLists.txt` — her iki yeni `.cpp` `XVAULT_SOURCES`'a eklendi.

**Host test:** `attest_test` → **9/9 PASS** (Verified/GREEN, Unlocked/ORANGE,
Failed/RED, SelfSigned/YELLOW, OCTET-STRING sarmalı, StrongBox seviyesi, çöp/boş/
kesik girdide güvenli düşüş). JNI sarmalayıcı `-fno-exceptions -fno-rtti -Werror`
ile derlendi.

### Kotlin (yazıldı + incelendi; CI-derleme BEKLİYOR)
- `KeyAttestation.kt` — `System.loadLibrary("xvault")`, `nativeParseKeyAttestation`,
  `VerifiedBootState`/`AttestationSecurityLevel` enum'ları, `BootIntegrity`
  (`showsTamperedBoot`).
- `BootIntegrityProbe.kt` — `@Singleton @Inject`; EC anahtarı attestation
  meydanmazıyla üretir (StrongBox→TEE düşüşü), `getCertificateChain`, tüm adımlar
  `runCatching` → hata durumunda `BootIntegrity.unavailable` (ASLA fırlatmaz).

### Karar katmanına bağlama (`AntiTamperManager`)
`AntiTamperManager` native bulgu maskesini yayınlarken (`publish`), donanım AVB
kanıtı **"doğrulanmış + kilitli + TEE/StrongBox"** ise tek-yönlü bir mandal
(`suppressSoftwareRoot`) kurar ve **yalnızca yazılım `ROOT_SU`/`ROOT_MAGISK`/
`ROOT_KSU` sezgi-bitlerini** maskeden bastırır.

Kurallar (fail-safe):
- Bastırma **yalnızca** `attested && state==VERIFIED && deviceLocked==true &&
  securityLevel ∈ {TEE, StrongBox}` iken olur.
- **FATAL** bulgulara (Frida, Xposed, imza-uyumsuzluğu, TracerPid) **ASLA**
  dokunulmaz.
- Belirsizlikte (attestation yok / yazılım-seviye / SelfSigned / açık) **eski
  maske korunur** — bastırma yapılmaz.
- Ölçüm arka planda (`Dispatchers.IO`), başlatmayı engellemez; tüm hatalar yutulur.

Sonuç: kilitli+doğrulanmış boot'a sahip temiz bir Galaxy'de artık yanlış
"KernelSU belirtisi" uyarısı görünmez; gerçekten kurcalanmış cihazda AVB
`UNVERIFIED`/`FAILED` gösterir (veya FATAL bulgu yakalanır).

---

## 2) Play Integrity — ENTEGRASYON TALİMATI (uygulanmadı)

**Neden uygulanmadı:** Play Integrity kararını (verdict) güvenle doğrulamak için
**Google bulut projesi + bir arka-uc (backend)** gerekir; nonce'i backend üretir,
verdict'ı backend Google'un ortak anahtarıyla doğrular. Yalnızca istemci tarafı
yarım bir kontrol sağlar ve bu ortamda arka-uc/cloud projesi yok.

**Nasıl bağlanır (gelecek iş):**
1. Bağımlılık: `com.google.android.play:integrity`.
2. Backend: nonce üret → istemciye ver → `IntegrityManager.requestIntegrityToken`
   → token'ı backend'e gönder → backend JWS'i doğrula (Google ROT anahtarı) →
   `deviceIntegrity.deviceRecognitionVerdict` oku (`MEETS_DEVICE_INTEGRITY`,
   `MEETS_BASIC_INTEGRITY`, `MEETS_STRONG_INTEGRITY`).
3. `AntiTamperManager`'a ek sinyal olarak bağla: backend'den dönen
   `MEETS_STRONG_INTEGRITY` ise AVB ile aynı şekilde yazılım-root bastırmasını
   güçlendir; `MEETS_*` değilse ek degraded bulgu.

---

## 3) Knox eFuse / Knox Attestation — ENTEGRASYON TALİMATI (uygulanmadı)

**Neden uygulanmadı:** Samsung Knox SDK'nın çalışması için **Knox lisans anahtarı**
(KMDAic; geliştirici hesabına bağlı) ve `knoxsdk` bağımlılığı gerekir; lisans bu
ortamda temin edilemez.

**Nasıl bağlanır (gelecek iş):**
1. `com.samsung.android.knox:knoxsdk` bağımlılığı + lisans aktivasyonu
   (`KnoxManager.registerLicense`).
2. Knox attestation / eFuse durumu: Knox'un donanım-destekli attestation'ı
   cihazda root/özel-imza göstergesi (warranty/eFuse biti) bildirir.
3. `AntiTamperManager`'a ek donanım kanıtı olarak bağla; Samsung cihazlarda AVB
   kanıtını çapraz-doğrular.

---

## 4) Yazılım sezgiler neden silinmedi?

`ROOT_SU`/`ROOT_MAGISK`/`ROOT_KSU` (`fatal=false`, degraded) **korunur** ama
**donanım kanıtıyla bastırılabilir** hâle getirildi. Sebep: bu bitler bazı
temiz cihazlarda yanlış-pozitif veriyordu (kullanıcının "sürekli KernelSU
sanıyor" şikâyeti). Silmek yerine, sağlam donanım kanıtı varken maskelenirler;
aksi hâlde (belirsizlik) eski davranış korunur (fail-safe).

## 5) Doğrulama durumu

- ✅ Native AVB ayrıştırıcı: host-testli (9/9), JNI derlendi.
- ⚠️ Kotlin (`KeyAttestation`, `BootIntegrityProbe`, `AntiTamperManager`
  bağlantısı): yazıldı + incelendi; **CI-derleme ve gerçek cihaz testi BEKLİYOR**
  (bu ortamda JDK/SDK/NDK/adb yok).
- 📄 Play Integrity / Knox: entegrasyon talimatı; harici bağımlılık (backend /
  Knox lisansı) gerektirir.
