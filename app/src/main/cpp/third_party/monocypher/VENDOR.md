# Monocypher — vendored kaynak

| Alan | Değer |
|---|---|
| Upstream | https://github.com/LoupVaillant/Monocypher |
| Sürüm | 4.0.3 |
| Commit | `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f` |
| Lisans | BSD-2-Clause **veya** CC0-1.0 (ikili lisans; bkz. `LICENCE.md`) |
| Değişiklik | **Yok** — upstream dosyaları birebir kopyalandı |

## Dosyalar ve SHA-256

| Dosya | SHA-256 | Rol |
|---|---|---|
| `monocypher.c` | `f1f838cdd483bdebe0df0ff5c5ed60535e496f769c6a2f933ac4c0b114207123` | Çekirdek (BLAKE2b, X25519, `crypto_eddsa_*`, ChaCha20, Poly1305, Argon2) |
| `monocypher.h` | `fcaf6ed771358bb4f40fba016f6518ae86ec02b1b877d2cc35ad92d3a26fd7b3` | Çekirdek başlık |
| `monocypher-ed25519.c` | `ce0d2f8e32ca8f66398ba5b3456cc74327c3eff14e7b950ce7d57be9025cc453` | İsteğe bağlı RFC 8032 Ed25519 (SHA-512): `crypto_ed25519_check` |
| `monocypher-ed25519.h` | `3a3035181f991a158d0e1c7567258f0bae8ba0f1f23c5512b4a1db1b3c9730ce` | Başlık |
| `LICENCE.md` | `a5781770269d2516e52ba4863f790c10a16da4089a1e81823aee19ff1e9026b0` | Lisans metni |

`monocypher-ed25519.c` içindeki `Monocypher version __git__` satırı upstream
kaynak ağacının şablon değeridir (sürüm damgası dağıtım aracıyla doldurulur);
kod değişikliği değildir.

## Neden iki dosya ve neden `crypto_ed25519_*`?

- Monocypher'ın çekirdek `crypto_eddsa_*` fonksiyonları **BLAKE2b tabanlı**
  Monocypher'a özgü bir EdDSA varyantıdır; RFC 8032 imzalarını **doğrulamaz**.
  Bu, `scripts/ota_host_test/run.sh` içinde RFC 8032 TEST 2 vektörüyle
  gösterildi (çekirdek `crypto_eddsa_check` → -1; OpenSSL 3.0 → geçerli).
- RFC uyumlu Ed25519 (SHA-512) isteğe bağlı modüldedir: `crypto_ed25519_check`.
  Doğrulama, S < L ve nokta-üyeliği kontrollerini paylaşılan
  `crypto_eddsa_check_equation` içinde yapar (malleability reddi host
  testinde S+L vakasıyla doğrulanır).
- Seçim gerekçesi (rapor §10): JCA Ed25519 API 33+ gerektirir (minSdk 26);
  BoringSSL yolu googlesource `master` etiketine bağlıydı (tekrarlanamaz);
  Monocypher tek dosya, commit-pinli, host'ta test edilebilir.

## Güncelleme kuralı

Sürüm veya dosya değişirse: yeni commit'i bu dosyaya yaz, SHA-256 tablosunu
yenile, `bash scripts/ota_host_test/run.sh` **yeşil olmadan** birleştirme.
