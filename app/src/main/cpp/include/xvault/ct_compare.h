// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault — sabit zamanlı bayt karşılaştırması (yan kanal koruması)
//
//  KURAL: GİZLİ veri (MAC/etiket, anahtar, parola, özet) `memcmp`, `==` ya da
//  erken-çıkışlı döngüyle karşılaştırılmaz. Bu fonksiyon tüm baytları işler;
//  sonuç, eşleşme konumundan bağımsız olarak aynı sürede hesaplanır.
//  Uzunluk genel bilgidir (çağıran sabit uzunlukları garanti eder).
//
//  Not: C11 Annex K memcmp_s taşınabilir değildir (NDK/glibc'de yok); bu
//  nedenle Monocypher'a güvenmek yerine tek-satırlık XOR birikimi kullanılır
//  ve sonuç uçucu bir okumayla sarılarak derleyicinin erken çıkış üretmesi
//  engellenir. 16/32/64 bayt için monocypher `crypto_verify*` de kullanılabilir.
// ═══════════════════════════════════════════════════════════════════════════
#ifndef XVAULT_CT_COMPARE_H_
#define XVAULT_CT_COMPARE_H_

#include <stddef.h>
#include <stdint.h>

namespace xvault {

/** a ve b'nin ilk n baytı eşit mi? (sabit zamanlı; n==0 → true). */
inline bool CtEqual(const void* a, const void* b, size_t n) noexcept {
  const uint8_t* pa = static_cast<const uint8_t*>(a);
  const uint8_t* pb = static_cast<const uint8_t*>(b);
  uint8_t diff = 0;
  for (size_t i = 0; i < n; ++i) {
    diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(pa[i] ^ pb[i]));
  }
  volatile uint8_t sink = diff;  // Erken çıkış/optimizasyon engeli.
  return sink == 0;
}

}  // namespace xvault

#endif  // XVAULT_CT_COMPARE_H_
