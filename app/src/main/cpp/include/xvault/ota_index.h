// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_index.h
//  İMZALI SÜRÜM KATALOĞU (index.json) doğrulaması — Faz 3, rapor §10.2 (3).
//
//  Dosya çifti (GitHub Release varlıkları, değiştirilemez):
//    index.json  : kanonik JSON (Python tarafında sort_keys, ayırıcı yok).
//                  İmza bu dosyanın TAM baytları üzerindedir.
//    index.sig   : ikili, JSON DEĞİL:
//                    [1 bayt key_id_len (1..128)] [key_id] [64 bayt Ed25519]
//
//  Güvenlik: JSON ayrıştırması İMZA DOĞRULANDIKTAN SONRA yapılır (TCB dışı).
//  Sürüm-geri-sarma (index seq) kontrolü istemcinin kalıcı durumunda yapılır.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

#include "xvault/ota_status.h"

namespace xvault {

inline constexpr size_t kOtaMaxIndexBytes = 256U * 1024U;
// key_id_len(1) + key_id(en fazla 128) + imza(64).
inline constexpr size_t kOtaIndexSigMaxBytes = 1U + 128U + 64U;

// Üretim yolu: key_id ile güven deposunda (ota_trust) anahtar bulur ve doğrular.
//   kOk → geçerli; kMalformed → biçim; kKeyUnknown → anchor yok;
//   kSigInvalid → imza uyuşmadı; kTooLarge → sınır aşımı.
OtaStatus OtaVerifyIndexSig(const uint8_t* index, size_t index_len,
                            const uint8_t* sig_file, size_t sig_len) noexcept;

// Test/araç yolu: anchor tablosu yerine VERİLEN anahtarla doğrular.
// Üretim kodu bu fonksiyonu KULLANMAZ (yalnızca host testleri).
OtaStatus OtaVerifyIndexSigWithKey(const uint8_t* index, size_t index_len,
                                   const uint8_t* sig_file, size_t sig_len,
                                   const char* expected_key_id,
                                   const uint8_t public_key[32]) noexcept;

}  // namespace xvault
