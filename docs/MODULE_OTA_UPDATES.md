# X-Vault · OTA Modülü — Güvenli Güncelleme ve İmza Doğrulama

> **Kapsam:** Ed25519 imzalı güncelleme zarfları (OTM1), anti-rollback,
> Doğrulanmış-RAM aşamalandırma (`memfd` + seal) ve atomik uygulama.
> İmza geçmeden **hiçbir paket** işleme alınmaz; açık veri diske
> **doğrulanmadan yazılmaz**.

---

## 1. Neden Ed25519? (RSA-4096'ya Karşı Karar)

| Ölçüt | Ed25519 | RSA-4096 |
|---|---|---|
| İmza boyutu | 64 B | 512 B |
| Doğrulama hızı (mobil) | ~0.05 ms | ~1–2 ms |
| Padding oracle riski | Yok (deterministik) | PSS dikkat ister |
| Uygulama kütüphanesi | Monocypher 4.0.3 (`crypto_ed25519_check`, RFC 8032; commit-pinli) | Tek dosya, OpenSSL/BoringSSL bağımlılığı yok |

Ed25519; küçük imza, hızlı ve yan-kanal-dirençli doğrulama sunar.
Güvenlik seviyesi (~128 bit) OTA tehdit modeli için yeterlidir.

---

## 2. OTM1 Zarf Formatı

Bilinçli karar: **JSON değil sabit ikili yerleşim**. TCB'de JSON ayrıştırıcı
yoktur; kanonik baytlar yinelenen-anahtar/escape/unicode belirsizliklerini
ortadan kaldırır. Python imzalayıcı ile C++ ayrıştırıcı birebir aynıdır
(birlikte-çalışabilirlik host testinde kanıtlanır).

```
offset  boyut  alan
0       4      magic: 'O' 'T' 'M' '1'
4       2      format_version: u16 (0x0001)
6       2      flags: u16 (bit0=kritik/güvenlik güncellemesi)
8       4      package_version: u32 (anti-rollback sayacı)
12      4      min_app_version: u32
16      8      payload_size: u64
24      32     payload_sha256
56      2      target_len: u16 (1..128, görünür ASCII 0x21..0x7E)
58      T      target (örn. "alpine-rootfs")
58+T    2      key_id_len: u16 (1..128, görünür ASCII)
..      K      key_id (güven deposu seçici)
..      8      issued_at: u64 (unix epoch sn, >0 zorunlu)
..      64     signature: Ed25519(önceki TÜM baytlar)
```

Katı kurallar: boyut TAM eşleşmeli (eksik/fazla bayt = `MALFORMED`);
bilinmeyen flag biti = red; `issued_at == 0` = red; adlar görünür ASCII.

---

## 3. Doğrulama Boru Hattı (Sıralama Kritiktir)

```
zarf parse (katı)
  → key_id güven deposunda mı? (yoksa KEY_UNKNOWN)
  → Ed25519 doğrula (geçmezse SIG_INVALID — DUR)
  → politika: hedef → anti-rollback → min-app → freshness
  → yükü TEK GEÇİŞTE özetle + memfd'ye kopyala (TOCTOU yok)
  → SHA-256 karşılaştır (sabit-zamanlı; uyuşmazsa HASH_MISMATCH)
  → lseek(0) + F_SEAL_* (değişmez) + boyut doğrula
  → seal'li FD döndür → atomik yayın → sürüm commit
```

**Önemli değişmezler:**
- İmza geçmeden politika/kopyalama çalışmaz (sıralama kodda zorunludur).
- Özetlenen baytlar = mühürlenen baytlar (aynı `pread` geçişi).
- `"eşit sürüm"` = idempotent yeniden-kurulum (onarım) → izinli;
  `"küçük sürüm"` = `ROLLBACK` → red.

---

## 4. Güven Deposu ve Anahtar Töreni

Public key'ler **gizli değildir**; bütünlükleri APK imzasıyla (+ Modül 4
anti-tamper) korunur. KeyStore'a koymak ek güvence vermez — NDK'ya
gömülüdür (`ota_trust.cpp`). Quorum 1-of-N'dir (`key_id` seçer).

**Üretim töreni (ÇEVRİMDIŞI, hava-boşluklu makine):**

```bash
# 1) RFC öz-doğrulama (şart)
python3 scripts/ota_tool.py selftest

# 2) Kök anahtar üret (seed EKRANA basılır — HSM/kâğıt yedekle, ASLA ağa çıkarma)
python3 scripts/ota_tool.py keygen --label xvault-ota-root-v1

# 3) Basılan C dizisini ota_trust.cpp'ye göm (EXAMPLE anchor'ı SİL)

# 4) Paketi imzala (çevrimdışı)
python3 scripts/ota_tool.py build --seed-hex <SEED> --key-id xvault-ota-root-v1 \
  --target alpine-rootfs --pkg-ver 8 --min-app 1 \
  --payload rootfs.bin --out update.otm1 --flags 1
```

**Rotasyon:** yeni anchor ekle (uygulama güncellemesi) → paketleri yeni
anahtarla imzala → eski anchor'ı sonraki sürümde kaldır. Eski imzalı
paketler anti-rollback sayacı sayesinde yeniden oynatılamaz.

**Test anchor'ı:** `xvault-ota-test-v1` YALNIZCA debug derlemelerinde
gömülüdür (`-DXV_OTA_ENABLE_TEST_KEY=1`, Gradle debug). Private seed
atılmıştır; zarf fikstürü `app/src/androidTest/assets/ota/` altındadır.
Release derleme test zarflarını `KEY_UNKNOWN` ile reddeder.

---

## 5. Anti-Rollback Çapası

Kayıtlı sürüm `OtaStateStore`'da (AES-256-GCM `EncryptedSharedPreferences`)
tutulur: çevrimdışı yedekleme-tahrifatına karşı bütünlüklü.

**Yazma sırası (kritik):** dosya ÖNCE atomik yayınlanır, sürüm SONRA
`commit()`lenir (senkron, dayanıklı). Arada crash → eski kayıt + yeni
dosya → sonraki güncelleme idempotent yeniden-uygular (kendiliğinden
iyileşir). Tersi sıra rollback deliği açardı.

**Dürüst sınır:** yazılım-katmanı sayaçlar root saldırgana karşı tam güvenli
değildir. Üretim sertleştirme yolu: donanımsal rollback koruması
(RPMB güvenli sayacı / Verified Boot rollback index) — yol haritasında.

---

## 6. Atomik Uygulama

`OtaApplier`: dup'lanmış FD → aynı-dizinde `.tmp` → `fsync` →
**yazılan dosyanın yeniden-özeti** (`nativeHashFd`, torn-write koruması) →
`rename` (POSIX atomik, aynı dosya-sistemi) → dizin `fsync`.
Hedef adda yarım dosya ASLA görünmez. Hedef adları katı alfabe ile
sınırlıdır (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}` — yol geçişi imkânsız).

---

## 7. Taşıma Güvenliği, İndirme Sınırları ve Anahtar Kaynağı

- **Kaynak sabit:** `BuildConfig.OTA_INDEX_URL` =
  `https://github.com/a23521745-hub/X-Folder/releases/latest/download/index.json`.
  Kullanıcı URL giremez; `index.sig` aynı dizindedir.
- **Şemalar:** yalnız `https`. `file://` yalnızca `BuildConfig.DEBUG` derlemesinde
  (çevrimdışı test); yayın derlemesinde reddedilir.
- **Güvenlik çapası TLS değildir:** imza Ed25519 (Monocypher, RFC 8032) ile üretim
  anchor'ına karşı doğrulanır. TLS derinlemesine savunmadır.
- **İndirme tavanları:** index ≤ 256 KiB; index.sig ≤ 193 B; zarf ≤ 64 KiB;
  yük = zarftaki boyutla birebir (≤ 256 MiB); APK = indeksteki boyutla birebir
  (≤ 300 MiB) ve SHA-256 eşleşmeli.
- **Ed25519 yolu:** tek uygulama `monocypher-ed25519.c` (`crypto_ed25519_check`).
  JCA ve BoringSSL Ed25519 yolları kaldırıldı; BoringSSL/JNI yedeği yalnız SHA-256
  sağlar. Ayrıntı: `app/src/main/cpp/third_party/monocypher/VENDOR.md`.
- **Yayın kapısı:** `XV_RELEASE_BUILD` (CMake) ve `gradle.taskGraph.whenReady`;
  `keys/ota_release_anchor.h` yoksa veya imza pini eksikse derleme durur.

---

## 8. Dosya Yapısı

```
app/src/main/cpp/
  include/xvault/  ota_status.h ota_format.h ota_trust.h ota_crypto.h ota_index.h
  src/ota_ed25519.cpp              crypto_ed25519_check sarmalayıcısı (Monocypher)
  src/ota_index.cpp                imzalı index doğrulama (anchor tablosu)
  src/ota_format.cpp               OTM1 codec + politika (saf C++, host testli)
  src/ota_trust.cpp                güven deposu; yayın anchor'ı (keys/ota_release_anchor.h)
  src/ota_crypto_boringssl.cpp     SHA-256 (Ed25519 yok)
  src/ota_crypto_jni_fallback.cpp  SHA-256 (JNI yedeği; Ed25519 yok)
  src/ota_stage.cpp                doğrulama orkestratörü (tek-geçiş + seal)
  src/jni_ota.cpp                  NativeOta JNI (nativeVerifyIndex dahil)
  third_party/monocypher/          monocypher.c/.h, monocypher-ed25519.c/.h, VENDOR.md
app/src/main/java/.../vault/ota/
  OtaIndex.kt                      index şeması + sıkı ayrıştırıcı
  OtaPolicy.kt                     saf politika (dondurma, tazelik, mimari, min-app)
  OtaManager.kt                    denetle (checkUpdates) / uygula (applyPayload, downloadApk)
  OtaStateStore.kt                 hedef sürümü + indeks sürüm çapası (yalnız ileri)
  OtaApplier.kt                    atomik yayın (files/ota/active/<target>)
  NativeOta.kt                     JNI bildirimleri
  ApkInstaller.kt                  PackageInstaller oturumu (kullanıcı onayı)
  OtaInstallResultReceiver.kt      onay ekranı yönlendirmesi (exported=false)
  OtaException.kt  OtaManifestInfo.kt
scripts/ota_tool.py                imzalayıcı (keygen, build, release, verify-index …)
scripts/ci_release.py              yayın kapıları (sürüm, anchor, SPKI pini, APK, payload, spec)
scripts/ci_annotate.py             test hatalarını check-run annotation'a dönüştürür
scripts/ota_host_test/             native host testi (RFC 8032, OTM1, index)
app/src/androidTest/assets/ota/    test zarfı + yükü (TEST anahtarı)
```

---

## 9. Sonraki Modüllerle İlişki

- **Modül 3 (Alpine CLI):** `target=alpine-rootfs` yükleri bu boruyla
  dağıtılır; seal'li FD Modül 3 kurucusuna aktarılır (extraction + seccomp).
- **Modül 4 (anti-tamper):** güven deposu bütünlüğü APK-imza + runtime
  bütünlük kontrolleriyle korunur; `KEY_UNKNOWN`/`SIG_INVALID` alarmları
  Modül 4 telemetrisine bağlanabilir.

---

## 10. Faz 3 — OtaCheck (2026-10-09 durumu)

**Akış (kullanıcı tek düğmeye basar):**

1. **Güncellemeleri Denetle** → `OtaManager.checkUpdates()`:
   index.json + index.sig indir → `nativeVerifyIndex` (Ed25519) → `OtaIndexParser`
   → `OtaPolicy.checkIndexFreshness` (seq geri sarma → `ROLLBACK`; gelecek/bayat zaman)
   → seq yalnız İLERİ commit edilir → karar: APK (daha yüksek `version_code`) ve payload
   (cihaz mimarisi, daha yüksek `package_version`, `min_app_version ≤ uygulama`).
2. **Uygula** (yalnız güncelleme varsa):
   - Payload: zarfı indir → `nativeVerifyManifest` → zarf ↔ İMZALI indeks girdisi
     çapraz kontrolü (hedef, sürüm, min-app, boyut, sha256) → yükü indir →
     `nativeVerifyAndStage` → `OtaApplier` (atomik) → sürüm commit.
   - APK: indir → boyut + SHA-256 → `ApkInstaller` (PackageInstaller oturumu) →
     **sistem onay ekranı** (sessiz kurulum yok).

**İndeks şeması** (`format = xfolder-ota-index/1`; anahtarlar sıralı, boşluksuz, ASCII):
`seq`, `issued_at`, `key_id`, `app{version_code, version_name, min_sdk, apk_url, apk_sha256, apk_size}`,
`payloads[{target, package_version, min_app_version, critical, payload_size, payload_sha256, payload_url, envelope_url}]`.
`version_code = major*10000 + minor*100 + patch` (ör. 1.0.0 = 10000; 1.1.0 = 10100).
İmza dosyası: `[u8 key_id_len][key_id][64 B Ed25519]`.

**Doğrulama (yerelde):**

- `bash scripts/ota_host_test/run.sh` → native host testi (RFC 8032 + OTM1 + index): 66/66.
- JVM (saf Kotlin; yerel derleyici + Gson/JUnit taklitleriyle): `OtaIndexParserTest` 24/24,
  `OtaPolicyTest` 19/19, `OtaStatusTest` 5/5 (toplam 48/48).
- Android derlemesi (Kotlin + NDK/CMake) ve birim testleri: CI'da doğrulandı (`8c9dbb0`, tüm adımlar yeşil; rapor §14).

**Bilinen sınırlar:**

- Cihaz/emülatör testleri yapılmadı: PackageInstaller onayı, targetSdk 36 ekranları,
  uçtan uca `connectedCheck`.
- Payload tüketimi: uygulama `files/ota/active/<target>` dosyasını yazar; PRoot kurulumu
  (`SandboxManager`) bu dosyayı henüz KULLANMAZ (bağlanacak).
- Sürüm ve indeks çapaları yazılım katmanındadır (EncryptedSharedPreferences); kök
  yetkili saldırgana karşı donanımsal rollback yoktur (rapor §11.1).
- İmza seed'i kaybolursa mevcut kurulumlar yeni yayınları kabul etmez (anchor
  değişmeden anahtar değişemez). Yedekleme ve anahtar planı rapor §11.1'dedir.
