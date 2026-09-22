// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 4 — anti_tamper protokolü (NDK tarafı).
//
//  Katmanlar:
//   - anti_tamper_scan.cpp: saf POSIX tarayıcılar (JNI YOK — host-testli).
//   - anti_tamper.cpp: JNI + bekçi-iş-parçacığı + müdahale (_exit).
//   - secure_mem.cpp: canlı-tampon kayıt-defteri (toplu silme hedefi).
//
//  Bulgu-bitleri Kotlin `TamperFinding` ile BİREBİR eşleşmelidir.
//  Şiddet: FATAL_MASK → müdahale (sil+çık); DEGRADED_MASK → kilit-kapama
//  sinyali (öldürmez); bit-→mesaj eşlemesi Kotlin tarafındadır.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace xvault {

// ── Bulgu bitleri (sıralama SABİT — Kotlin aynası!) ──
constexpr uint32_t kTfDebuggerTracerpid = 1u << 0;
constexpr uint32_t kTfDebuggerTraceme = 1u << 1;
constexpr uint32_t kTfFridaPort = 1u << 2;
constexpr uint32_t kTfFridaProc = 1u << 3;
constexpr uint32_t kTfFridaMaps = 1u << 4;
constexpr uint32_t kTfFridaFiles = 1u << 5;
constexpr uint32_t kTfXposedMaps = 1u << 6;
constexpr uint32_t kTfXposedFiles = 1u << 7;
constexpr uint32_t kTfRootSu = 1u << 8;
constexpr uint32_t kTfRootMagisk = 1u << 9;
constexpr uint32_t kTfRootKsu = 1u << 10;
constexpr uint32_t kTfSignerMismatch = 1u << 11;
constexpr uint32_t kTfDebuggableBuild = 1u << 12;
constexpr uint32_t kTfApkUnreadable = 1u << 13;
constexpr uint32_t kTfSignerUnpinned = 1u << 14;
constexpr uint32_t kTfSignerNoCrypto = 1u << 15;

// NOT (2026-09-22 cihaz-gerçeği): kTfDebuggerTraceme DEGRADED'e indirildi —
// API 36+ OEM-kısıtlı ortamlarda PTRACE_TRACEME EPERM döner (izleyici YOK,
// TracerPid=0 iken doğrulandı) → yanlış-pozitif FATAL kasa-kilidi üretiyordu.
// GERÇEK izleyici kapsamı kTfDebuggerTracerpid'de (FATAL) korunur.
constexpr uint32_t kTfFatalMask =
    kTfDebuggerTracerpid | kTfFridaPort | kTfFridaProc |
    kTfFridaMaps | kTfFridaFiles | kTfXposedMaps | kTfXposedFiles |
    kTfSignerMismatch;

constexpr uint32_t kTfDegradedMask =
    kTfDebuggerTraceme | kTfRootSu | kTfRootMagisk | kTfRootKsu |
    kTfDebuggableBuild | kTfApkUnreadable | kTfSignerUnpinned |
    kTfSignerNoCrypto;

// ── Güvenlik seviyesi (Kotlin SecurityLevel ile eşleşir) ──
constexpr int32_t kTamperClean = 0;
constexpr int32_t kTamperDegraded = 1;
constexpr int32_t kTamperFatal = 2;

int32_t TamperLevelFor(uint32_t findings) noexcept;

// ─────────────────────────────────────────────
//  Saf ayrıştırıcılar (host-testli, G/Ç YOK)
// ─────────────────────────────────────────────

// "TracerPid:\t123" satırını okur; bulamazsa/bozuksa -1.
long ParseTracerPid(const char* data, size_t len) noexcept;

// /proc/net/tcp(biçimli) veride ":<hex-port>" arar (durum-duyarsız).
bool TcpDataHasPort(const char* data, size_t len, uint16_t port) noexcept;

// Durum-duyarsız alt-dize araması (ikili-güvenli).
bool MemCaseContains(const char* hay, size_t hayLen,
                     const char* needle) noexcept;

// DER TLV okuyucu (kısa + ≤4 bayt uzun-biçim; yüksek-etiket YOK).
struct DerTlv {
  uint8_t tag;
  const uint8_t* value;
  size_t valueLen;
  size_t totalLen;  // Başlık + değer.
};
bool DerReadTlv(const uint8_t* p, size_t len, DerTlv* out) noexcept;

// PKCS#7 SignedData bloğundan İLK sertifikanın SPKI TLV baytlarını bulur
// (kopyasız — gösterici bloğun içini gösterir).
bool Pkcs7FirstSpki(const uint8_t* block, size_t len, const uint8_t** spki,
                    size_t* spkiLen) noexcept;

// Bellek-içi ZIP'te EOCD + merkez-dizin konumunu bulur.
bool ZipLocateEocd(const uint8_t* file, size_t fileLen, uint32_t* cdOff,
                   uint32_t* cdCount, uint32_t* cdSize) noexcept;

// 64-karakter hex pini bayta çevirir.
bool ParseSignerPinHex(const char* hex64, uint8_t out32[32]) noexcept;

// ─────────────────────────────────────────────
//  Dosya-tabanlı taramalar (POSIX: /proc + FS)
// ─────────────────────────────────────────────

uint32_t CheckTracerPid() noexcept;

// PTRACE_TRACEME'i BİR KEZ dener: 0 sahiplenildi, 1 zaten-bizim,
// -1 reddedildi (debugger izliyor OLABİLİR).
int TracemeOnce() noexcept;

uint32_t CheckFridaPort() noexcept;  // :27042 (tcp + tcp6).
uint32_t CheckFridaProc() noexcept;  // Süreçler + kendi iş-parçacık adları.
uint32_t CheckMapsKeywords() noexcept;   // FRIDA_MAPS | XPOSED_MAPS.
uint32_t CheckSuspiciousFiles() noexcept;  // FRIDA/XPOSED/ROOT dosya izleri.
uint32_t CheckDebuggable() noexcept;  // ro.debuggable + test-keys.
uint32_t CheckMounts() noexcept;      // mountinfo'da magisk/ksu izi.

// ─────────────────────────────────────────────
//  APK imzalayan-pin doğrulaması
// ─────────────────────────────────────────────

// Derleme-pinini okur (yok/bozuk → false = UNPINNED).
bool SignerPinConfigured(uint8_t out32[32]) noexcept;

// 1 TÜM imzalayanlar pine uyar, 0 uyuşmazlık,
// -EIO okunamadı, -ENOENT imza-bloğu yok, -EBADMSG ayrıştırma-bozuk,
// -ENOSYS kripto-arka-uç yok (BoringSSL kapalı derleme).
int ApkVerifySigner(const char* apkPath, const uint8_t pin32[32]) noexcept;

// APK'nın akan SHA-256'sı (teşhis; ZORLAMA DEĞİL — bkz. doküman).
// 0 OK, -EIO okunamadı, -ENOSYS kripto yok.
int ApkStreamSha256(const char* apkPath, uint8_t out32[32]) noexcept;

// ─────────────────────────────────────────────
//  Toplu taramalar + sertleştirme + müdahale
// ─────────────────────────────────────────────

// Bekçi-tarama: imza HARİÇ her şey (hızlı, periyodik).
uint32_t DynamicCheck() noexcept;

// Tam-tarama: dinamik + imza-pin (apkPath null → imza atlanır).
uint32_t FullCheck(const char* apkPathOrNull) noexcept;

// prctl(PR_SET_DUMPABLE, 0) — best-effort (döküm + dış-ptrace engeli).
void HardenProcess() noexcept;

// Kayıtlı TÜM hassas tamponları sıfırlar ve _exit(1) ile çıkar. DÖNMEZ.
[[noreturn]] void WipeAndExit(uint32_t findings) noexcept;

}  // namespace xvault
