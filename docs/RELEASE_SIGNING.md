# Üretim İmza Anahtarı — A-1 Rehberi (KULLANICI adımı)

> **Durum:** Şipşen APK'lar **debug anahtarıyla imzalı** — kod, imza
> altyapısını hazır tutuyor (`app/build.gradle.kts` → `vaultRelease`
> signingConfig). Aşağıdaki 3 adımı SADECE SEN yapabilirsin; anahtar
> asla bana/repo'ya verilmez.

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
