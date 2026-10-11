// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Cihaz-bütünlüğü — Android Anahtar Attestation (AVB) ayrıştırıcı
//
//  AMAÇ: "sağlam kanıt". Root/Magisk/KernelSU gibi yazılım taramaları YUMŞAK
//  bulgulardır (yanlış-pozitif/atlama). Donanım-destekli GERÇEK kanıt, Android
//  Keystore anahtar attestation zincirinin yaprağında gömülüdür: RootOfTrust
//  içindeki `verifiedBootState` (AVB) ve `deviceLocked`. Bu değerler TEE/
//  StrongBox tarafından imzalanır ve uygulama katmanında sahtelenemez.
//
//  SAF: tamamen bellek-içi DER ayrıştırma; G/Ç, malloc, aygıt-erişimi YOK.
//  Yüksek-etiket (high-tag-number) numaraları desteklenir (RootOfTrust [700]).
//  Her adım sınır-kontrollü; bozuk/eksik girdide parsed=false + kBootUnknown.
//
//  Host-testli: scripts/attestation_host/ (37 PASS, sentetik DER; CI'da koşar).
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

namespace xvault {

// AVB verifiedBootState (RootOfTrust.verifiedBootState ENUMERATED).
constexpr int32_t kBootVerified = 0;    // YEŞİL: bootloader kilitli + geçerli imza
constexpr int32_t kBootSelfSigned = 1;  // SARI: kilitli ama test/kendi-imzalı anahtar
constexpr int32_t kBootUnverified = 2;  // TURUNCU: bootloader AÇIK / doğrulanamadı
constexpr int32_t kBootFailed = 3;      // KIRMIZI: doğrulama BAŞARISIZ
constexpr int32_t kBootUnknown = -1;    // belirlenemedi (ayrıştırma/erişim yok)

// Attestation güvenlik-seviyesi (KeyDescription alanları).
constexpr int32_t kSecSoftware = 0;
constexpr int32_t kSecTee = 1;
constexpr int32_t kSecStrongBox = 2;
constexpr int32_t kSecUnknown = -1;

struct KeyAttestationInfo {
  int32_t attestationVersion = 0;
  int32_t attestationSecurityLevel = kSecUnknown;  // KeyDescription'un yeri
  int32_t keymasterSecurityLevel = kSecUnknown;    // anahtarın yeri
  int32_t verifiedBootState = kBootUnknown;         // kBoot*
  int32_t deviceLocked = -1;                        // 1 kilitli, 0 açık, -1 bilinmiyor
  bool rootOfTrustPresent = false;                  // RootOfTrust bulundu mu
  bool parsed = false;                              // yapı anlaşıldı mı
};

// `der`: X.509 attestation UZANTISI değeri (getExtensionValue çıktısı: ya
// doğrudan KeyDescription SEQUENCE (0x30) ya da onu saran OCTET STRING (0x04)).
// Saf ayrıştırma; bozuk girdide parsed=false döner (asla fırlatmaz).
KeyAttestationInfo ParseKeyAttestationExtension(const uint8_t* der,
                                                size_t len) noexcept;

}  // namespace xvault
