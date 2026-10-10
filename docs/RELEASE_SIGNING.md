# Üretim İmza Anahtarı — A-1 Rehberi (KULLANICI adımı)

> **Durum (2026-10-09):** Yayın APK'ları yalnızca `v*` etiketinde, korumalı
> `release` ortamında ve gizli değerlerle imzalanır (`.github/workflows/release.yml`).
> Derleme yerelde debug anahtarıyla kalır. Anahtarlar repoya ASLA girmez.
> Aşağıdaki §0 güncel akıştır; §1–3 keystore üretiminin ayrıntısıdır.

## 0) Güncel yayın akışı (Faz 3, bağlayıcı)

- **Tetik:** yalnız `v*` etiketi. Etiket, `app/build.gradle.kts` içindeki
  `xfVersionMajor/Minor/Patch` ile birebir eşleşmeli. Bu geliştirme sürümü `v1.1.0` → versionCode `10100` kullanır.
- **Ortam:** `release` (Settings → Environments). Gözden geçirme onayı önerilir.
  `contents: write` yalnızca bu job'dadır.
- **Secrets:** `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_PASSWORD`,
  `XV_RELEASE_KEYSTORE_B64` (keystore'un base64'ü), `XV_OTA_SEED_HEX` (OTA Ed25519
  seed'i, 64 hex karakter).
- **Vars:** `RELEASE_KEY_ALIAS`, `XV_SIGNER_SPKI_SHA256`. İlk yayında
  `XV_SIGNER_SPKI_SHA256` boş bırakılabilir: iş akışı hesaplanan pini hata
  mesajında gösterir; onu doğrulayıp buraya yazın.
- **Üretim OTA anahtarı (tek sefer, kendi makinenizde):**

  ```bash
  python3 scripts/ota_tool.py keygen --key-id release-2026-01 \
    --seed-out ~/xfolder-ota-seed.hex \
    --header-out app/src/main/cpp/keys/ota_release_anchor.h
  ```

  - `--seed-out` **depo dışında** kalır (0600, O_EXCL). İçeriği (64 hex) GitHub
    Secrets'a `XV_OTA_SEED_HEX` olarak girin; yerel kopyayı güvenli bir yedekte tutun.
  - `keys/ota_release_anchor.h` yalnız ORTAK anahtarı içerir; commit edilir.
    Anchor yoksa yayın derlemesi `FATAL_ERROR` ile durur.
- **Keystore:** §1 ile üretin, sonra `base64 -w0 xfolder-release.jks` çıktısını
  `XV_RELEASE_KEYSTORE_B64` olarak ekleyin.
- **CI kapıları (sırayla):** sürüm/etiket; seed ↔ anchor eşleşmesi; sertifika SPKI
  pini (vars ↔ keystore); APK v2 imzası ve sertifika eşleşmesi; Alpine payload
  sha256 pinleri (`SandboxManager.kt` ile birebir); index imzasının anchor ile
  doğrulanması.
- **Dikkat — ilk kurulum:** debug anahtarıyla kurulu uygulama, release APK ile
  güncellenemez (imza farkı). Önce verinizi dışa aktarın, uygulamayı kaldırıp
  release APK'yı kurun. Kaldırma uygulama verisini siler.
- **Dikkat — anahtar kaybı:** seed kaybolursa veya sızarsa mevcut kurulumlar yeni
  yayınları kabul etmez/yeni anchor gerekir (rapor §11.1).


## 1) Anahtar üret (tek seferlik, kendi makinen)

```bash
keytool -genkeypair -v \
  -keystore xfolder-release.jks \
  -alias xfolder \
  -keyalg RSA -keysize 4096 -validity 10950 \
  -storetype PKCS12
```

- **Yedekleme 3-2-1:** `.jks` + şifreleri çevrimdışı 2 kopya (USB + baskı),
  1 kopya güvenli bulutta. **Anahtar kaybedilirse uygulama güncellemesi
  imzalanamaz** (aynı paket adına yeni anahtar = kaldır+yeniden kur =
  kasa verisi silinir — o yüzden kurtarma zarfı var, ama yine de).
- Şifreleri parola-yöneticinde tut; repoya KOYMA.

## 2) Derlemeye bağla (yerel)

`X-Folder/keystore.properties` (repo kökü; **.gitignore'da**):

```properties
RELEASE_STORE_FILE=/mutlak/veya/goreli/xfolder-release.jks
RELEASE_STORE_PASSWORD=•••
RELEASE_KEY_ALIAS=xfolder
RELEASE_KEY_PASSWORD=•••
```

Sonra: `./gradlew assembleRelease` → `app-release.apk` artık üretim
anahtarıyla imzalı. Doğrula:

```bash
apksigner verify --print-certs app/build/outputs/apk/release/app-release.apk
```

## 3) CI'ya bağla (GitHub → Settings → Secrets and variables → Actions)

| Secret | Değer |
|---|---|
| `RELEASE_STORE_FILE` | base64(.jks) — workflow'da `echo "$KEY_B64" \| base64 -d > release.jks` |
| `RELEASE_STORE_PASSWORD` | şifre |
| `RELEASE_KEY_ALIAS` | `xfolder` |
| `RELEASE_KEY_PASSWORD` | şifre |

Kod tarafı hiçbir değişiklik istemez: `signingProp()` önce
`keystore.properties`, sonra ortam değişkenlerine bakar; ikisi de yoksa
debug anahtarına düşer (test/CI kurulabilirliği korunur).

## Notlar

- **Platform (sistem) imzası** ayrıdır: `PLATFORM_*` önekli aynı mekanizma
  (yalnız `assembleSystem` varyantı; normal dağıtımla ilişkisi yok).
- **Anahtar döndürme:** APK Signature Scheme v3 rotasyonu desteklenir;
  yeni anahtara geçiş planı gerekmedikçe ertelenir.
- Debug-imzalı APK kurulu cihazda üretim-imzalı sürüme geçiş: **önce
  kaldır** (imza farkı) — kasa verisi gider; istersen önce Sistem Durumu →
  Kurtarma kartından zarf kur, yeniden kurulumdan sonra Geri yükle.
