// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 4 — saf POSIX tarayıcılar (JNI YOK).
//
//  Bu dosya host'ta (x86_64 Linux, g++) DERLENEBİLİR ve test edilir:
//   - JNI/__android_log YOK; BoringSSL YOKSA kripto-işlevler -ENOSYS döner.
//   - zlib YOKSA (XV_TAMPER_NO_ZLIB) sıkıştırılmış imza-blokları hata verir;
//     NDK derlemesinde zlib HER ZAMAN vardır.
//  Syscall/SDK davranışı hakkında varsayım YOK — tüm okumalar sınırlı,
//  tüm ayrıştırmalar sınır-kontrollüdür.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/anti_tamper.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif
#if XV_USE_BORINGSSL
#include <openssl/sha.h>
#endif
#ifndef XV_TAMPER_NO_ZLIB
#include <zlib.h>
#endif

#include <string>
#include <vector>

namespace xvault {
namespace {

// ── Küçük yardımcılar ──

int HexVal(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

uint32_t ReadU32LE(const uint8_t* p) noexcept {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

uint16_t ReadU16LE(const uint8_t* p) noexcept {
  return static_cast<uint16_t>(p[0]) |
         (static_cast<uint16_t>(p[1]) << 8);
}

// Dosyayı en-fazla `cap` bayt okur; -1 G/Ç-hatası.
ssize_t ReadFileCapped(const char* path, std::vector<char>& out,
                       size_t cap) noexcept {
  out.clear();
  const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  ssize_t total = 0;
  char buf[4096];
  for (;;) {
    if (static_cast<size_t>(total) >= cap) break;
    const ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -1;
    }
    if (n == 0) break;
    size_t want = static_cast<size_t>(n);
    if (static_cast<size_t>(total) + want > cap)
      want = cap - static_cast<size_t>(total);
    out.insert(out.end(), buf, buf + want);
    total += static_cast<ssize_t>(want);
  }
  close(fd);
  return total;
}

bool PathExistsExec(const char* path) noexcept {
  return access(path, X_OK) == 0;
}

bool PathExistsAny(const char* path) noexcept {
  struct stat st;
  return stat(path, &st) == 0;
}

// PATH içinde çalıştırılabilir `name` arar.
bool SearchPath(const char* name) noexcept {
  const char* pathEnv = getenv("PATH");
  if (pathEnv == nullptr || name == nullptr || name[0] == '\0') return false;
  const size_t nameLen = strlen(name);
  if (nameLen > 200) return false;
  char dir[1024];
  const char* p = pathEnv;
  for (;;) {
    const char* colon = strchr(p, ':');
    const size_t dirLen =
        colon != nullptr ? static_cast<size_t>(colon - p) : strlen(p);
    if (dirLen > 0 && dirLen < sizeof(dir) - nameLen - 2) {
      memcpy(dir, p, dirLen);
      dir[dirLen] = '/';
      memcpy(dir + dirLen + 1, name, nameLen + 1);
      if (access(dir, X_OK) == 0) return true;
    }
    if (colon == nullptr) break;
    p = colon + 1;
    if (*p == '\0') break;
  }
  return false;
}

bool IsPidDir(const char* name) noexcept {
  if (name == nullptr || name[0] == '\0') return false;
  for (const char* p = name; *p != '\0'; ++p) {
    if (!isdigit(static_cast<unsigned char>(*p))) return false;
  }
  return true;
}

#ifdef __ANDROID__
int GetProp(const char* key, char* value, size_t valueCap) noexcept {
  char tmp[PROP_VALUE_MAX];
  const int len = __system_property_get(key, tmp);
  if (len <= 0 || valueCap == 0) return 0;
  const size_t copy =
      static_cast<size_t>(len) < valueCap ? static_cast<size_t>(len) : valueCap - 1;
  memcpy(value, tmp, copy);
  value[copy] = '\0';
  return static_cast<int>(copy);
}
#endif

// ── Anahtar-kelime listeleri (hepsi küçük-harf; MemCaseContains) ──

const char* const kFridaProcKeywords[] = {
    "frida", "gadget", "gum-js", "re.frida", "frida-server", "frida-agent",
    nullptr,
};
const char* const kFridaMapsKeywords[] = {
    "frida", "gadget", "gum-js", "re.frida", nullptr,
};
const char* const kXposedMapsKeywords[] = {
    "xposed", "lsposed", "edxposed", "riru", "zygisk", nullptr,
};

bool AnyKeyword(const char* data, size_t len,
                const char* const* keywords) noexcept {
  for (const char* const* k = keywords; *k != nullptr; ++k) {
    if (MemCaseContains(data, len, *k)) return true;
  }
  return false;
}

bool CommMatches(const char* commBuf, size_t commLen,
                 const char* const* keywords) noexcept {
  // comm tek-satırdır; yine de ikili-güvenli tara.
  return AnyKeyword(commBuf, commLen, keywords);
}

}  // namespace

// ══════════════════════════════════════
//  Saf ayrıştırıcılar
// ══════════════════════════════════════

int32_t TamperLevelFor(uint32_t findings) noexcept {
  if ((findings & kTfFatalMask) != 0u) return kTamperFatal;
  if ((findings & kTfDegradedMask) != 0u) return kTamperDegraded;
  return kTamperClean;
}

long ParseTracerPid(const char* data, size_t len) noexcept {
  static const char kKey[] = "TracerPid:";
  if (data == nullptr || len < sizeof(kKey)) return -1;
  const size_t keyLen = sizeof(kKey) - 1;
  for (size_t i = 0; i + keyLen <= len; ++i) {
    if (memcmp(data + i, kKey, keyLen) != 0) continue;
    size_t j = i + keyLen;
    while (j < len && (data[j] == ' ' || data[j] == '\t')) ++j;
    if (j >= len || !isdigit(static_cast<unsigned char>(data[j]))) return -1;
    long pid = 0;
    while (j < len && isdigit(static_cast<unsigned char>(data[j]))) {
      pid = pid * 10 + (data[j] - '0');
      if (pid > 4194304L) return -1;  // Olası-dışı PID.
      ++j;
    }
    return pid;
  }
  return -1;
}

bool TcpDataHasPort(const char* data, size_t len, uint16_t port) noexcept {
  if (data == nullptr || len < 5) return false;
  // ":HHHH" kalıbı — /proc/net/tcp uç-noktası gösterimi.
  for (size_t i = 0; i + 5 <= len; ++i) {
    if (data[i] != ':') continue;
    int v = 0;
    bool ok = true;
    for (size_t k = 1; k <= 4; ++k) {
      const int h = HexVal(data[i + k]);
      if (h < 0) {
        ok = false;
        break;
      }
      v = (v << 4) | h;
    }
    if (ok && v == static_cast<int>(port)) return true;
  }
  return false;
}

bool MemCaseContains(const char* hay, size_t hayLen,
                     const char* needle) noexcept {
  if (hay == nullptr || needle == nullptr) return false;
  const size_t nlen = strlen(needle);
  if (nlen == 0 || nlen > hayLen) return false;
  for (size_t i = 0; i + nlen <= hayLen; ++i) {
    bool match = true;
    for (size_t k = 0; k < nlen; ++k) {
      const unsigned char a =
          static_cast<unsigned char>(tolower(static_cast<unsigned char>(hay[i + k])));
      const unsigned char b =
          static_cast<unsigned char>(tolower(static_cast<unsigned char>(needle[k])));
      if (a != b) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

bool DerReadTlv(const uint8_t* p, size_t len, DerTlv* out) noexcept {
  if (p == nullptr || out == nullptr || len < 2) return false;
  const uint8_t tag = p[0];
  if ((tag & 0x1Fu) == 0x1Fu) return false;  // Yüksek-etiket formu YOK.
  size_t hdr = 2;
  size_t vlen = 0;
  const uint8_t l0 = p[1];
  if ((l0 & 0x80u) == 0u) {
    vlen = l0;
  } else {
    const size_t nbytes = static_cast<size_t>(l0 & 0x7Fu);
    if (nbytes == 0 || nbytes > 4 || 2 + nbytes > len) return false;
    for (size_t i = 0; i < nbytes; ++i)
      vlen = (vlen << 8) | p[2 + i];
    hdr = 2 + nbytes;
  }
  if (hdr + vlen > len) return false;
  out->tag = tag;
  out->value = p + hdr;
  out->valueLen = vlen;
  out->totalLen = hdr + vlen;
  return true;
}

// SEQ içeriğindeki alt-TLV'leri gezer; `want`-inci çocuğu döndürür.
bool DerChildAt(const uint8_t* seq, size_t seqLen, size_t want,
                DerTlv* out) noexcept {
  size_t off = 0;
  size_t idx = 0;
  DerTlv tlv;
  while (off < seqLen) {
    if (!DerReadTlv(seq + off, seqLen - off, &tlv)) return false;
    if (idx == want) {
      *out = tlv;
      return true;
    }
    ++idx;
    off += tlv.totalLen;
  }
  return false;
}

// [n] EXPLICIT/IMPLICIT kapsayıcının iç baytlarını döndürür (kopyasız).
bool DerUnwrapContext(const DerTlv& ctx, const uint8_t** inner,
                      size_t* innerLen) noexcept {
  if ((ctx.tag & 0xC0u) != 0x80u) return false;  // Bağlam-sınıfı değil.
  *inner = ctx.value;
  *innerLen = ctx.valueLen;
  return true;
}

bool Pkcs7FirstSpki(const uint8_t* block, size_t len, const uint8_t** spki,
                    size_t* spkiLen) noexcept {
  if (block == nullptr || spki == nullptr || spkiLen == nullptr || len == 0)
    return false;
  // ContentInfo ::= SEQ { oid, [0] EXPLICIT SignedData }.
  DerTlv ci;
  if (!DerReadTlv(block, len, &ci) || ci.tag != 0x30u) return false;
  DerTlv signedWrap;
  if (!DerChildAt(ci.value, ci.valueLen, 1, &signedWrap)) return false;
  const uint8_t* sd = nullptr;
  size_t sdLen = 0;
  if (!DerUnwrapContext(signedWrap, &sd, &sdLen)) return false;
  // SignedData ::= SEQ { ... }.
  DerTlv sdSeq;
  if (!DerReadTlv(sd, sdLen, &sdSeq) || sdSeq.tag != 0x30u) return false;
  // Çocuklarda [0] IMPLICIT sertifika-kümesini ARA (sürüm-farklarına dayanıklı).
  const uint8_t* certs = nullptr;
  size_t certsLen = 0;
  {
    size_t off = 0;
    DerTlv child;
    while (off < sdSeq.valueLen) {
      if (!DerReadTlv(sdSeq.value + off, sdSeq.valueLen - off, &child))
        return false;
      if (child.tag == 0xA0u) {
        certs = child.value;
        certsLen = child.valueLen;
        break;
      }
      off += child.totalLen;
    }
  }
  if (certs == nullptr || certsLen == 0) return false;
  // İLK sertifika.
  DerTlv cert;
  if (!DerReadTlv(certs, certsLen, &cert) || cert.tag != 0x30u) return false;
  // Certificate ::= SEQ { tbsCertificate, ... } → ilk çocuk.
  DerTlv tbs;
  if (!DerChildAt(cert.value, cert.valueLen, 0, &tbs) || tbs.tag != 0x30u)
    return false;
  // tbs ::= SEQ { [0] sürüm?, seri, imza-alg, veren, geçerlilik, konu,
  //               SPKI, ... } → SPKI dizini: sürümsüz 5, sürümlü 6.
  size_t spkiIdx = 5;
  DerTlv first;
  if (!DerChildAt(tbs.value, tbs.valueLen, 0, &first)) return false;
  if (first.tag == 0xA0u) spkiIdx = 6;  // Sürüm alanı var.
  DerTlv spkiTlv;
  if (!DerChildAt(tbs.value, tbs.valueLen, spkiIdx, &spkiTlv)) return false;
  if (spkiTlv.tag != 0x30u) return false;
  // SPKI TLV'sinin TAMAMI (başlık dâhil) hashlenir — RFC 7469 tarzı.
  const uint8_t* tlvStart = spkiTlv.value - (spkiTlv.totalLen - spkiTlv.valueLen);
  *spki = tlvStart;
  *spkiLen = spkiTlv.totalLen;
  return true;
}

bool ZipLocateEocd(const uint8_t* file, size_t fileLen, uint32_t* cdOff,
                   uint32_t* cdCount, uint32_t* cdSize) noexcept {
  static const uint32_t kEocdMagic = 0x06054B50u;
  if (file == nullptr || fileLen < 22) return false;
  // EOCD, dosyanın son 22 + 65535 baytı İÇİNDEDİR.
  size_t tail = fileLen < 65558 ? fileLen : 65558;
  size_t base = fileLen - tail;
  for (size_t i = tail; i >= 22; --i) {
    const size_t pos = base + (i - 22);
    if (ReadU32LE(file + pos) != kEocdMagic) {
      if (i == 22) break;
      continue;
    }
    const uint16_t commentLen = ReadU16LE(file + pos + 20);
    if (pos + 22 + commentLen != fileLen) {
      if (i == 22) break;
      continue;  // Sahte-eşleşme (yorum-uzunluğu tutmuyor).
    }
    if (cdCount != nullptr) *cdCount = ReadU16LE(file + pos + 10);
    if (cdSize != nullptr) *cdSize = ReadU32LE(file + pos + 12);
    if (cdOff != nullptr) *cdOff = ReadU32LE(file + pos + 16);
    return true;
  }
  return false;
}

bool ParseSignerPinHex(const char* hex64, uint8_t out32[32]) noexcept {
  if (hex64 == nullptr || out32 == nullptr) return false;
  if (strlen(hex64) != 64) return false;
  for (size_t i = 0; i < 32; ++i) {
    const int hi = HexVal(hex64[2 * i]);
    const int lo = HexVal(hex64[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out32[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

// ══════════════════════════════════════
//  Dosya-tabanlı taramalar
// ══════════════════════════════════════

uint32_t CheckTracerPid() noexcept {
  std::vector<char> data;
  if (ReadFileCapped("/proc/self/status", data, 65536) < 0) return 0;
  const long pid = ParseTracerPid(data.data(), data.size());
  if (pid > 0) return kTfDebuggerTracerpid;
  return 0;
}

int TracemeOnce() noexcept {
  // Zaten izleniyorsak çekirdek EPERM ile reddeder.
  errno = 0;
  const long rc = ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
  if (rc == 0) return 0;
  return -1;
}

uint32_t CheckFridaPort() noexcept {
  static const uint16_t kFridaPort = 27042;
  std::vector<char> data;
  if (ReadFileCapped("/proc/net/tcp", data, 1048576) >= 0 &&
      TcpDataHasPort(data.data(), data.size(), kFridaPort))
    return kTfFridaPort;
  data.clear();
  if (ReadFileCapped("/proc/net/tcp6", data, 1048576) >= 0 &&
      TcpDataHasPort(data.data(), data.size(), kFridaPort))
    return kTfFridaPort;
  return 0;
}

uint32_t CheckFridaProc() noexcept {
  // (a) /proc/<pid>/{comm,cmdline} gezintisi (tavan: 4096 süreç).
  DIR* proc = opendir("/proc");
  if (proc != nullptr) {
    size_t seen = 0;
    struct dirent* ent = nullptr;
    while ((ent = readdir(proc)) != nullptr && seen < 4096) {
      if (!IsPidDir(ent->d_name)) continue;
      ++seen;
      char path[64];
      // %.31s: PID-dizinleri rakamdır (IsPidDir-filtreli); kesme-payıyla
      // -Wformat-truncation temizliği (var-olmayan-yol → atlanır).
      snprintf(path, sizeof(path), "/proc/%.31s/comm", ent->d_name);
      std::vector<char> comm;
      if (ReadFileCapped(path, comm, 256) > 0 &&
          CommMatches(comm.data(), comm.size(), kFridaProcKeywords)) {
        closedir(proc);
        return kTfFridaProc;
      }
      snprintf(path, sizeof(path), "/proc/%.31s/cmdline", ent->d_name);
      std::vector<char> cmd;
      if (ReadFileCapped(path, cmd, 1024) > 0 &&
          AnyKeyword(cmd.data(), cmd.size(), kFridaProcKeywords)) {
        closedir(proc);
        return kTfFridaProc;
      }
    }
    closedir(proc);
  }
  // (b) KENDİ iş-parçacık adlarımız (enjekte-gadget: "gum-js-*", "frida-*").
  DIR* tasks = opendir("/proc/self/task");
  if (tasks != nullptr) {
    struct dirent* ent = nullptr;
    while ((ent = readdir(tasks)) != nullptr) {
      if (!IsPidDir(ent->d_name)) continue;
      char path[80];
      snprintf(path, sizeof(path), "/proc/self/task/%.31s/comm", ent->d_name);
      std::vector<char> comm;
      if (ReadFileCapped(path, comm, 256) > 0 &&
          CommMatches(comm.data(), comm.size(), kFridaProcKeywords)) {
        closedir(tasks);
        return kTfFridaProc;
      }
    }
    closedir(tasks);
  }
  return 0;
}

uint32_t CheckMapsKeywords() noexcept {
  std::vector<char> maps;
  if (ReadFileCapped("/proc/self/maps", maps, 4 * 1024 * 1024) < 0) return 0;
  uint32_t out = 0;
  if (AnyKeyword(maps.data(), maps.size(), kFridaMapsKeywords))
    out |= kTfFridaMaps;
  if (AnyKeyword(maps.data(), maps.size(), kXposedMapsKeywords))
    out |= kTfXposedMaps;
  return out;
}

uint32_t CheckSuspiciousFiles() noexcept {
  uint32_t out = 0;
  // Frida kalıntıları.
  static const char* const kFridaFiles[] = {
      "/data/local/tmp/frida-server",
      "/data/local/tmp/re.frida.server",
      "/sbin/frida-server",
      "/system/bin/frida-server",
      "/system/xbin/frida-server",
      nullptr,
  };
  for (const char* const* p = kFridaFiles; *p != nullptr; ++p) {
    if (PathExistsAny(*p)) {
      out |= kTfFridaFiles;
      break;
    }
  }
  // Xposed / LSPosed / EdXposed kalıntıları.
  static const char* const kXposedFiles[] = {
      "/system/framework/XposedBridge.jar",
      "/data/data/de.robv.android.xposed.installer",
      "/data/data/org.meowcat.edxposed.manager",
      "/data/data/org.lsposed.manager",
      nullptr,
  };
  for (const char* const* p = kXposedFiles; *p != nullptr; ++p) {
    if (PathExistsAny(*p)) {
      out |= kTfXposedFiles;
      break;
    }
  }
  // su ikilisi (public yollarda GÖRÜNÜR olanlar).
  static const char* const kSuPaths[] = {
      "/system/bin/su",  "/system/xbin/su", "/sbin/su",
      "/su/bin/su",      "/data/local/su", "/data/local/bin/su",
      "/data/local/xbin/su", nullptr,
  };
  for (const char* const* p = kSuPaths; *p != nullptr; ++p) {
    if (PathExistsExec(*p)) {
      out |= kTfRootSu;
      break;
    }
  }
  if ((out & kTfRootSu) == 0 && SearchPath("su")) out |= kTfRootSu;
  // Magisk izleri (root'suz-uid ile çoğunlukla GÖRÜNMEZ — best-effort).
  static const char* const kMagiskPaths[] = {
      "/sbin/.magisk", "/data/adb/magisk", "/data/adb/magisk.db",
      "/data/adb/modules", nullptr,
  };
  for (const char* const* p = kMagiskPaths; *p != nullptr; ++p) {
    if (PathExistsAny(*p)) {
      out |= kTfRootMagisk;
      break;
    }
  }
  if ((out & kTfRootMagisk) == 0 && SearchPath("magisk"))
    out |= kTfRootMagisk;
  // KernelSU izleri (best-effort).
  static const char* const kKsuPaths[] = {
      "/data/adb/ksu", "/data/adb/ksud", nullptr,
  };
  for (const char* const* p = kKsuPaths; *p != nullptr; ++p) {
    if (PathExistsAny(*p)) {
      out |= kTfRootKsu;
      break;
    }
  }
  if ((out & kTfRootKsu) == 0 && SearchPath("ksud")) out |= kTfRootKsu;
  return out;
}

uint32_t CheckDebuggable() noexcept {
#ifdef __ANDROID__
  char value[PROP_VALUE_MAX];
  if (GetProp("ro.debuggable", value, sizeof(value)) > 0 &&
      strcmp(value, "1") == 0)
    return kTfDebuggableBuild;
  if (GetProp("ro.build.tags", value, sizeof(value)) > 0 &&
      MemCaseContains(value, strlen(value), "test-keys"))
    return kTfRootSu;  // test-keys: özel/root'lu derleme göstergesi.
#else
  (void)0;
#endif
  return 0;
}

uint32_t CheckMounts() noexcept {
  std::vector<char> mounts;
  if (ReadFileCapped("/proc/self/mountinfo", mounts, 1024 * 1024) < 0)
    return 0;
  uint32_t out = 0;
  if (MemCaseContains(mounts.data(), mounts.size(), "magisk"))
    out |= kTfRootMagisk;
  if (MemCaseContains(mounts.data(), mounts.size(), "ksu")) out |= kTfRootKsu;
  return out;
}

// ══════════════════════════════════════
//  APK imzalayan-pin doğrulaması
// ══════════════════════════════════════

bool SignerPinConfigured(uint8_t out32[32]) noexcept {
#if defined(XV_APK_SIGNER_SHA256)
  return ParseSignerPinHex(XV_APK_SIGNER_SHA256, out32);
#else
  (void)out32;
  return false;
#endif
}

namespace {

// Tek bir imza-bloğu dosya-konumunu okur (yerel-başlık + veri).
// `uncompressed` çıktısı STORED/DEFLATED'i çözülmüş verir; ≤1MB.
[[maybe_unused]] bool ReadSignerBlock(
    int fd, int64_t fileSize, uint32_t localOff,
    std::vector<uint8_t>& uncompressed) noexcept {
  uncompressed.clear();
  if (localOff + 30 > static_cast<uint64_t>(fileSize)) return false;
  uint8_t lfh[30];
  ssize_t n = pread(fd, lfh, sizeof(lfh), static_cast<off_t>(localOff));
  if (n != static_cast<ssize_t>(sizeof(lfh))) return false;
  if (ReadU32LE(lfh) != 0x04034B50u) return false;
  const uint16_t method = ReadU16LE(lfh + 8);
  uint32_t compSize = ReadU32LE(lfh + 18);
  uint32_t uncompSize = ReadU32LE(lfh + 22);
  const uint16_t nameLen = ReadU16LE(lfh + 26);
  const uint16_t extraLen = ReadU16LE(lfh + 28);
  const uint64_t dataOff =
      static_cast<uint64_t>(localOff) + 30u + nameLen + extraLen;
  // Veri-tanımlayıcılı girişler (bit-3) imza-bloklarında OLMAMALI; reddet.
  if ((ReadU16LE(lfh + 6) & 0x0008u) != 0u) return false;
  if (compSize == 0 || compSize > 1024 * 1024) return false;
  if (dataOff + compSize > static_cast<uint64_t>(fileSize)) return false;
  std::vector<uint8_t> comp(compSize);
  size_t got = 0;
  while (got < comp.size()) {
    n = pread(fd, comp.data() + got, comp.size() - got,
              static_cast<off_t>(dataOff + got));
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    got += static_cast<size_t>(n);
  }
  if (method == 0) {  // STORED.
    uncompressed = std::move(comp);
    return true;
  }
  if (method != 8) return false;  // Bilinmeyen yöntem.
#ifdef XV_TAMPER_NO_ZLIB
  (void)uncompSize;
  return false;
#else
  if (uncompSize == 0 || uncompSize > 1024 * 1024) return false;
  uncompressed.resize(uncompSize);
  uLongf destLen = uncompSize;
  const int zrc = uncompress(uncompressed.data(), &destLen, comp.data(),
                             static_cast<uLong>(comp.size()));
  if (zrc != Z_OK) {
    uncompressed.clear();
    return false;
  }
  uncompressed.resize(static_cast<size_t>(destLen));
  return true;
#endif
}

// META-INF/*.RSA/.DSA/.EC adı mı? (durum-duyarsız sonek).
bool IsSignerBlockName(const char* name, size_t nameLen) noexcept {
  static const char kPrefix[] = "META-INF/";
  if (nameLen <= sizeof(kPrefix) - 1 + 4) return false;
  for (size_t i = 0; i < sizeof(kPrefix) - 1; ++i) {
    if (tolower(static_cast<unsigned char>(name[i])) !=
        tolower(static_cast<unsigned char>(kPrefix[i])))
      return false;
  }
  if (name[nameLen - 1] == '/') return false;
  const char* ext = name + nameLen - 4;
  return (tolower(static_cast<unsigned char>(ext[0])) == '.' &&
          ((tolower(static_cast<unsigned char>(ext[1])) == 'r' &&
            tolower(static_cast<unsigned char>(ext[2])) == 's' &&
            tolower(static_cast<unsigned char>(ext[3])) == 'a') ||
           (tolower(static_cast<unsigned char>(ext[1])) == 'd' &&
            tolower(static_cast<unsigned char>(ext[2])) == 's' &&
            tolower(static_cast<unsigned char>(ext[3])) == 'a') ||
           (tolower(static_cast<unsigned char>(ext[1])) == 'e' &&
            tolower(static_cast<unsigned char>(ext[2])) == 'c')));
}

// Merkez-dizini gezer; imza-bloklarının yerel-ofsetlerini toplar (≤4).
[[maybe_unused]] bool CollectSignerOffsets(
    const uint8_t* cd, size_t cdLen, uint32_t cdCount, uint32_t* offsets,
    size_t* count) noexcept {
  *count = 0;
  size_t off = 0;
  // Merkez-dizin KİRLİ olabilir (saldırgan-APK); sıkı sınırlar.
  for (uint32_t i = 0; i < cdCount && i < 20000; ++i) {
    if (off + 46 > cdLen) return false;
    if (ReadU32LE(cd + off) != 0x02014B50u) return false;
    const uint16_t nameLen = ReadU16LE(cd + off + 28);
    const uint16_t extraLen = ReadU16LE(cd + off + 30);
    const uint16_t commentLen = ReadU16LE(cd + off + 32);
    const uint32_t localOff = ReadU32LE(cd + off + 42);
    if (off + 46 + nameLen + extraLen + commentLen > cdLen) return false;
    if (*count < 4 &&
        IsSignerBlockName(reinterpret_cast<const char*>(cd + off + 46),
                          nameLen)) {
      offsets[*count] = localOff;
      ++(*count);
    }
    off += 46 + nameLen + extraLen + commentLen;
  }
  return true;
}

}  // namespace

int ApkVerifySigner(const char* apkPath, const uint8_t pin32[32]) noexcept {
  if (apkPath == nullptr || apkPath[0] == '\0' || pin32 == nullptr)
    return -EIO;
#if !XV_USE_BORINGSSL
  (void)apkPath;
  (void)pin32;
  return -ENOSYS;
#else
  const int fd = open(apkPath, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -EIO;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size < 22 || st.st_size > (1LL << 31)) {
    close(fd);
    return -EIO;
  }
  const int64_t fileSize = static_cast<int64_t>(st.st_size);
  // EOCD kuyruğu.
  size_t tailLen = static_cast<size_t>(fileSize < 65558 ? fileSize : 65558);
  std::vector<uint8_t> tail(tailLen);
  size_t got = 0;
  while (got < tailLen) {
    const ssize_t n =
        pread(fd, tail.data() + got, tailLen - got,
              static_cast<off_t>(fileSize - static_cast<int64_t>(tailLen) + got));
    if (n < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -EIO;
    }
    if (n == 0) {
      close(fd);
      return -EIO;
    }
    got += static_cast<size_t>(n);
  }
  uint32_t cdOff = 0, cdCount = 0, cdSize = 0;
  if (!ZipLocateEocd(tail.data(), tailLen, &cdOff, &cdCount, &cdSize)) {
    close(fd);
    return -EBADMSG;
  }
  if (cdSize > 8 * 1024 * 1024 ||
      static_cast<uint64_t>(cdOff) + cdSize > static_cast<uint64_t>(fileSize)) {
    close(fd);
    return -EBADMSG;
  }
  std::vector<uint8_t> cd(cdSize);
  got = 0;
  while (got < cd.size()) {
    const ssize_t n = pread(fd, cd.data() + got, cd.size() - got,
                            static_cast<off_t>(cdOff + got));
    if (n < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -EIO;
    }
    if (n == 0) {
      close(fd);
      return -EIO;
    }
    got += static_cast<size_t>(n);
  }
  uint32_t offsets[4];
  size_t nOffsets = 0;
  if (!CollectSignerOffsets(cd.data(), cd.size(), cdCount, offsets,
                            &nOffsets) ||
      nOffsets == 0) {
    // Not: v2-only APK'lar; v1-bloğu yok → imza-bloğu bulunamadı.
    close(fd);
    return -ENOENT;
  }
  // TÜM imzalayanlar pine UYMALI (biri bile farklıysa: uyuşmazlık).
  for (size_t i = 0; i < nOffsets; ++i) {
    std::vector<uint8_t> block;
    if (!ReadSignerBlock(fd, fileSize, offsets[i], block)) {
      close(fd);
      return -EBADMSG;
    }
    const uint8_t* spki = nullptr;
    size_t spkiLen = 0;
    if (!Pkcs7FirstSpki(block.data(), block.size(), &spki, &spkiLen)) {
      close(fd);
      return -EBADMSG;
    }
    uint8_t digest[32];
    SHA256(spki, spkiLen, digest);
    uint8_t diff = 0;
    for (size_t k = 0; k < 32; ++k) diff |= digest[k] ^ pin32[k];
    // Sabit-süreli karşılaştırma + derhal-temizleme.
    volatile uint8_t* vdigest = digest;
    for (size_t k = 0; k < 32; ++k) vdigest[k] = 0;
    if (diff != 0) {
      close(fd);
      return 0;  // UYUŞMAZLIK — ölümcül bulgu.
    }
  }
  close(fd);
  return 1;  // TÜMÜ pine uydu.
#endif
}

int ApkStreamSha256(const char* apkPath, uint8_t out32[32]) noexcept {
  if (apkPath == nullptr || out32 == nullptr) return -EIO;
#if !XV_USE_BORINGSSL
  (void)apkPath;
  (void)out32;
  return -ENOSYS;
#else
  const int fd = open(apkPath, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -EIO;
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  uint8_t buf[65536];
  for (;;) {
    const ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -EIO;
    }
    if (n == 0) break;
    SHA256_Update(&ctx, buf, static_cast<size_t>(n));
  }
  close(fd);
  SHA256_Final(out32, &ctx);
  // Bağlam kalıntısını temizle.
  volatile uint8_t* vctx = reinterpret_cast<volatile uint8_t*>(&ctx);
  for (size_t i = 0; i < sizeof(ctx); ++i) vctx[i] = 0;
  return 0;
#endif
}

// ══════════════════════════════════════
//  Toplu taramalar + sertleştirme
// ══════════════════════════════════════

uint32_t DynamicCheck() noexcept {
  uint32_t out = 0;
  out |= CheckTracerPid();
  // TRACEME: bekçi-iş-parçacığından ÇAĞRILMAZ (sahiplik-initialized); yalnızca
  // dışarıdan çağrıldığında tek-kontrollü. Burada atlanır — FullCheck yapar.
  out |= CheckFridaPort();
  out |= CheckFridaProc();
  out |= CheckMapsKeywords();
  out |= CheckSuspiciousFiles();
  out |= CheckDebuggable();
  out |= CheckMounts();
  return out;
}

uint32_t FullCheck(const char* apkPathOrNull) noexcept {
  uint32_t out = DynamicCheck();
  if (TracemeOnce() < 0) out |= kTfDebuggerTraceme;
  if (apkPathOrNull == nullptr || apkPathOrNull[0] == '\0') return out;
  uint8_t pin[32];
  if (!SignerPinConfigured(pin)) {
    out |= kTfSignerUnpinned;
    return out;
  }
  const int vrc = ApkVerifySigner(apkPathOrNull, pin);
  volatile uint8_t* vpin = pin;
  for (size_t i = 0; i < 32; ++i) vpin[i] = 0;
  if (vrc == 1) {
    // İmza sağlam.
  } else if (vrc == 0) {
    out |= kTfSignerMismatch;
  } else if (vrc == -ENOSYS) {
    out |= kTfSignerNoCrypto;
  } else {
    out |= kTfApkUnreadable;
  }
  return out;
}

void HardenProcess() noexcept {
#ifdef PR_SET_DUMPABLE
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

}  // namespace xvault
