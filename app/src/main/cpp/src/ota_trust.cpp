// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_trust.cpp
//  Derlenmiş güven deposu. Saf C++ (host'ta test edilebilir).
//
//  ⚠️  ÜRETİM UYARISI: Aşağıdaki EXAMPLE anchor yalnızca geliştirme/
//  dokümantasyon içindir (RFC 8032 TEST 1 vektör anahtarı — herkesçe
//  bilinir!). Üretim derlemesinden ÖNCE gerçek kök anahtarla değiştirin:
//    1. Çevrimdışı makinede: scripts/ota_tool.py keygen --label <key-id>
//    2. Basılan C dizisini buraya gömün, key_id'yi güncelleyin.
//    3. Paketleri çevrimdışı seed ile imzalayın (ota_tool.py build).
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/ota_trust.h"
#include "xvault/ct_compare.h"

#include <string.h>

// Faz 3: ÜRETİM anchor'ı (yalnızca ORTAK anahtar; özel anahtar burada YOK).
// Dosya, yayın anahtarından `scripts/ota_tool.py keygen --header-out` ile
// üretilip COMMIT edilir. Yoksa yayın derlemesi CMake/#error ile durur.
#if __has_include("../keys/ota_release_anchor.h")
#include "../keys/ota_release_anchor.h"  // XV_OTA_RELEASE_KEY_ID / _PUBKEY
#define XV_HAVE_RELEASE_ANCHOR 1
#endif

// ⚠️  KRİTİK GÜVENLİK KAPISI
// Aşağıdaki EXAMPLE anchor RFC 8032 TEST 1 anahtarıdır — HERKESÇE BİLİNİR.
// Release derlemesine girmesi hâlinde SALDIRGAN kendi OTA zarfını imzalayıp
// doğrulatabilir (sistem UID'sinde kod çalıştırma). Bu yüzden yalnızca
// AÇIKÇA izin verilen derlemelerde gömülür:
//   -DXV_OTA_ALLOW_EXAMPLE_ANCHOR=1   (yalnızca dev/debug)
#if defined(XV_OTA_ALLOW_EXAMPLE_ANCHOR)
#pragma message( \
    "XVault OTA: EXAMPLE/DEMO trust anchor derlendi (ASLA release'e cikmayin!)")
#elif !defined(XV_OTA_PROD_KEYS)
#pragma message( \
    "XVault OTA: gercek trust anchor YOK - OTA dogrulamasi fail-closed (kKeyUnknown)")
#endif

namespace xvault {
namespace {

// RFC 8032 §7.1 TEST 1 public key (YALNIZCA ÖRNEK — gizli değil,
// herkesçe bilinir; üretimde KULLANMAYIN).
// hex: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
#if defined(XV_OTA_ALLOW_EXAMPLE_ANCHOR)
constexpr OtaTrustAnchor kExampleAnchor = {
    "xvault-ota-root-EXAMPLE-v1",
    {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe,
     0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6,
     0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a},
};
#endif  // XV_OTA_ALLOW_EXAMPLE_ANCHOR

#ifdef XV_OTA_ENABLE_TEST_KEY
// Enstrümantasyon test anahtarı — YALNIZCA DEBUG derlemelerinde.
// Üretim (release) derlemesinde bu anchor YOKTUR: test zarfları
// kKeyUnknown ile reddedilir. Private seed repoda DEĞİLDİR (atıldı);
// zarf fikstürü app/src/androidTest/assets/ota/ altındadır.
constexpr OtaTrustAnchor kTestAnchor = {
    "xvault-ota-test-v1",
    {0xc2, 0x08, 0x17, 0x49, 0xc3, 0x42, 0x37, 0x92, 0x0f, 0x66, 0xb9,
     0xa7, 0x9c, 0xc8, 0x57, 0x3e, 0x19, 0xfc, 0xa0, 0xc2, 0xf7, 0x46,
     0x62, 0x8b, 0x84, 0xc7, 0xd9, 0x61, 0xef, 0xec, 0xe4, 0x2d},
};
#pragma message("XVault OTA: TEST trust anchor ETKIN (debug-only olmali!)")
#endif

// Yayın derlemesi kapısı (derleme zamanı, çift güvence; CMake ile aynı).
#if defined(XV_RELEASE_BUILD)
#if !defined(XV_HAVE_RELEASE_ANCHOR)
#error "XV_RELEASE_BUILD: keys/ota_release_anchor.h yok (üretim OTA anahtarı zorunlu)"
#endif
#if defined(XV_OTA_ALLOW_EXAMPLE_ANCHOR) || defined(XV_OTA_ENABLE_TEST_KEY)
#error "XV_RELEASE_BUILD: örnek/test anchor yayın derlemesine giremez"
#endif
#endif

#if defined(XV_HAVE_RELEASE_ANCHOR)
constexpr OtaTrustAnchor kReleaseAnchor = {XV_OTA_RELEASE_KEY_ID,
                                           XV_OTA_RELEASE_PUBKEY};
#endif

constexpr const OtaTrustAnchor* kAnchors[] = {
#if defined(XV_OTA_ALLOW_EXAMPLE_ANCHOR)
    &kExampleAnchor,   // yalnızca dev/demo (herkesçe bilinen anahtar)
#endif
#ifdef XV_OTA_ENABLE_TEST_KEY
    &kTestAnchor,      // yalnızca debug (enstrümantasyon testleri)
#endif
#if defined(XV_HAVE_RELEASE_ANCHOR)
    &kReleaseAnchor,   // üretim (yayın) anahtarı
#endif
};
// Üretimde bu dizi BOŞTUR → OtaFindAnchor her zaman nullptr döner ve
// OTA paketleri kKeyUnknown ile reddedilir (fail-closed).

}  // namespace

size_t OtaTrustAnchorCount() noexcept {
  return sizeof(kAnchors) / sizeof(kAnchors[0]);
}

const OtaTrustAnchor* OtaFindAnchor(const uint8_t* key_id,
                                    size_t key_id_len) noexcept {
  if (key_id == nullptr || key_id_len == 0 || key_id_len > kOtaKeyIdMax) {
    return nullptr;
  }
  for (size_t i = 0; i < OtaTrustAnchorCount(); ++i) {
    const OtaTrustAnchor* a = kAnchors[i];
    const size_t n = strlen(a->key_id);
    if (n == key_id_len && xvault::CtEqual(a->key_id, key_id, n)) {
      return a;
    }
  }
  return nullptr;
}

}  // namespace xvault
