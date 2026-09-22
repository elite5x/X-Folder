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
| BoringSSL desteği | `ED25519_verify` (sabit-zamanlı) | Var, daha ağır |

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

## 7. Taşıma Güvenliği ve JNI-Yedek Davranışı

- URL şemaları: `https://` (üretim) ve `file://` (çevrimdışı/test).
  Güvenlik çapası TLS DEĞİL Ed25519'dur (TLS derinlemesine savunmadır).
- İndirmeler tavanlıdır (zarf ≤ 64 KiB; yük = zarftaki boyutla birebir).
- `XV_USE_BORINGSSL=0` derlemelerinde Ed25519 JCA'den denenir (API 33+);
  yoksa güncelleme **fail-closed** reddedilir (`NOT_SUPPORTED`) —
  güvensiz güncelleme yolu yoktur.

---

## 8. Dosya Yapısı

```
app/src/main/cpp/{include/xvault,src}/
  ota_status.h/.cpp(kısmi)   OtaStatus (JNI sözleşmesi)
  ota_format.h/.cpp          OTM1 codec + politika (saf C++, host-testli)
  ota_trust.h/.cpp           Güven deposu (saf C++)
  ota_crypto.h               Arka-uç arayüzü
  ota_crypto_boringssl.cpp   ED25519_verify + SHA-256 (önerilen)
  ota_crypto_jni_fallback.cpp JCA yedeği (fail-closed)
  ota_stage.h/.cpp           Doğrulama orkestratörü (tek-geçiş + seal)
  jni_ota.cpp                NativeOta JNI (self-bootstrap)
app/src/main/java/.../vault/ota/
  OtaException.kt  OtaManifestInfo.kt  NativeOta.kt
  OtaStateStore.kt OtaApplier.kt       OtaManager.kt
scripts/ota_tool.py          Çevrimdışı imzalayıcı (RFC-doğrulanmış Ed25519)
app/src/androidTest/assets/ota/  Test zarfı + yükü
```

## 9. Sonraki Modüllerle İlişki

- **Modül 3 (Alpine CLI):** `target=alpine-rootfs` yükleri bu boruyla
  dağıtılır; seal'li FD Modül 3 kurucusuna aktarılır (extraction + seccomp).
- **Modül 4 (anti-tamper):** güven deposu bütünlüğü APK-imza + runtime
  bütünlük kontrolleriyle korunur; `KEY_UNKNOWN`/`SIG_INVALID` alarmları
  Modül 4 telemetrisine bağlanabilir.
