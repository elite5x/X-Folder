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
  python3 scripts/ota_tool.py keygen --key-id xfolder-ota-release-2026-10 \
    --seed-out ~/xfolder-ota-seed.hex \
    --header-out app/src/main/cpp/keys/ota_release_anchor.h
  ```

  - `--seed-out` **depo dışında** kalır (0600, O_EXCL). İçeriği (64 hex) GitHub
    Secrets'a `XV_OTA_SEED_HEX` olarak girin; yerel kopyayı güvenli bir yedekte tutun.
  - `keys/ota_release_anchor.h` yalnız ORTAK anahtarı içerir; commit edilir.
    Anchor yoksa yayın derlemesi `FATAL_ERROR` ile durur.
  - 🔑 **BU ADIM SİZİN:** anahtarı kendi makinenizde üretin.
    `--seed-out` dosyasının içeriğini (64 hex) GitHub Secret'ına
    `XV_OTA_SEED_HEX` olarak girin; **ortak anahtar başlığını**
    (`--header-out` çıktısı) iletilin — o repoya commit edilir.
    Özel anahtar ne repoya ne de sohbete girer.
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

| Tür | Ad | Değer |
|---|---|---|
| Secret | `XV_RELEASE_KEYSTORE_B64` | `base64 -w0 xfolder-release.jks` çıktısı |
| Secret | `RELEASE_STORE_PASSWORD` | keystore şifresi |
| Secret | `RELEASE_KEY_PASSWORD` | anahtar şifresi |
| Secret | `XV_OTA_SEED_HEX` | OTA Ed25519 seed'i (64 hex) |
| Variable | `RELEASE_KEY_ALIAS` | `xfolder` |
| Variable | `XV_SIGNER_SPKI_SHA256` | sertifika SPKI-SHA256 pini (ilk yayında boş bırakılabilir) |

> **OTA anahtarını siz üretiyorsunuz.** `keys/ota_release_anchor.h`
> (yalnızca ORTAK anahtar) sizin makinenizdeki `keygen` çıktısından commit
> edilir; özel seed doğrudan GitHub Secret'a gider, repoya HİÇ girmez.
> Anchor dosyası olmadan yayın derlemesi `FATAL_ERROR` ile durur.

Kod tarafı hiçbir değişiklik istemez: `signingProp()` önce
`keystore.properties`, sonra ortam değişkenlerine bakar; ikisi de yoksa
debug anahtarına düşer (test/CI kurulabilirliği korunur).

## 4) İlk yayın ve OTA güncellemesi (çalışma akışı)

### 4.1 Tek seferlik GitHub kurulumu (~5 dakika)

1. **Settings → Environments → New environment** → ad: `release` → oluştur.
2. **Settings → Secrets and variables → Actions → Secrets** sekmesine 4 secret ekle
   (yukarıdaki tablo). `XV_OTA_SEED_HEX` = kendi makinenizdeki seed dosyasının
   içindeki 64 hex karakter (depoya koymayın).
3. Aynı ekranda **Variables** sekmesine 2 değişken ekle: `RELEASE_KEY_ALIAS`
   (`xfolder`) ve `XV_SIGNER_SPKI_SHA256` (ilk yayında BOŞ bırakılabilir — iş
   akışı doğru pini hata mesajında yazar; onu Variables'a yapıştırın ve iş
   akışını yeniden çalıştırın).
4. Yerel seed dosyasını güvenli bir yedeğe alın (kaybedilirse yeni anahtar
   gerekir); depo içinde bırakmayın.

### 4.2 İlk yayın (bir kez)

```bash
git tag v1.1.0 && git push origin v1.1.0
```

`release.yml` çalışır: testler → seed↔anchor eşleşmesi → imzalı APK →
`index.json` + `index.sig` → GitHub Release. APK'yı **telefona bir kez**
kurun (önce debug sürümü kaldırın — imza farkı vardır).

### 4.3 Sonraki her güncelleme (OTA — kur/kaldır YOK)

1. `app/build.gradle.kts` içinde sürümü bir adım büyüt
   (`1.1.0` → `1.1.1`; versionCode `10100` → `10101`). **Monoton artmak
   zorunda** — OTA anti-rollback buna dayanır.
2. `git tag v1.1.1 && git push origin v1.1.1`
3. Telefonda: **Sistem Durumu → Güncellemeleri Denetle → Uygula**.
   APK indirilir, SHA-256 doğrulanır ve sistem onay ekranı açılır.

> `releases/latest/download/index.json` adresi sabittir
> (`BuildConfig.OTA_INDEX_URL`); kullanıcı URL giremez. Debug derlemelerde
> OTA doğrulaması test anchor'ıyla, release derlemelerde üretim anchor'ıyla
> çalışır — OTA güncellemesi almak için cihazda **release** APK kurulu olmalıdır.

## Notlar

- **Platform (sistem) imzası** ayrıdır: `PLATFORM_*` önekli aynı mekanizma
  (yalnız `assembleSystem` varyantı; normal dağıtımla ilişkisi yok).
- **Anahtar döndürme:** APK Signature Scheme v3 rotasyonu desteklenir;
  yeni anahtara geçiş planı gerekmedikçe ertelenir.
- Debug-imzalı APK kurulu cihazda üretim-imzalı sürüme geçiş: **önce
  kaldır** (imza farkı) — kasa verisi gider; istersen önce Sistem Durumu →
  Kurtarma kartından zarf kur, yeniden kurulumdan sonra Geri yükle.
