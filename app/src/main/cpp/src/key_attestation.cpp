// X-Vault · Android Anahtar Attestation (AVB) DER ayrıştırıcı — bkz. key_attestation.h
// Saf, sınır-kontrollü, yüksek-etiket destekli. Gerçek yapı (source.android.com):
//   KeyDescription ::= SEQUENCE { attestationVersion INTEGER,
//     attestationSecurityLevel ENUMERATED, keymasterVersion INTEGER,
//     keymasterSecurityLevel ENUMERATED, attestationChallenge OCTET_STRING,
//     uniqueId OCTET_STRING, softwareEnforced AuthorizationList,
//     hardwareEnforced AuthorizationList }
//   rootOfTrust [704] EXPLICIT RootOfTrust   (AuthorizationList içinde)
//   RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET_STRING,
//     deviceLocked BOOLEAN, verifiedBootState ENUMERATED [, verifiedBootHash OCTET_STRING] }
#include "xvault/key_attestation.h"

#include <cstdint>

namespace xvault {
namespace {

constexpr int kMaxDepth = 10;

struct Tlv {
  const uint8_t* tag;    // etiket baytlarının başı
  size_t tagLen;
  const uint8_t* value;  // değer başı
  size_t valueLen;
  size_t totalLen;       // etiket + uzunluk + değer
};

// DER TLV okuyucu: kısa/uzun uzunluk (≤4 bayt) + yüksek-etiket-numarası.
bool ReadTlv(const uint8_t* p, size_t len, Tlv* out) {
  if (p == nullptr || len < 2 || out == nullptr) return false;
  size_t i = 0;
  const uint8_t first = p[i++];
  size_t tagLen = 1;
  if ((first & 0x1F) == 0x1F) {
    // Yüksek-etiket-numarası: MSB seti olan devam baytları + son bayt.
    while (i < len && (p[i] & 0x80) != 0) {
      i++;
      tagLen++;
      if (tagLen > 8) return false;
    }
    if (i >= len) return false;
    i++;
    tagLen++;
  }
  if (i >= len) return false;
  const uint8_t lenByte = p[i++];
  size_t valLen = 0;
  if (lenByte < 0x80) {
    valLen = lenByte;
  } else {
    const size_t numBytes = static_cast<size_t>(lenByte & 0x7F);
    if (numBytes == 0 || numBytes > 4) return false;  // belirsiz/aşırı uzunluk
    if (numBytes > len - i) return false;
    for (size_t k = 0; k < numBytes; k++) valLen = (valLen << 8) | p[i++];
  }
  if (valLen > len - i) return false;  // sınır taşması
  out->tag = p;
  out->tagLen = tagLen;
  out->value = p + i;
  out->valueLen = valLen;
  out->totalLen = i + valLen;
  return true;
}

bool TagByte(const Tlv& t, uint8_t b) {
  return t.tagLen == 1 && t.tag[0] == b;
}

bool IsConstructed(const Tlv& t) {
  return t.tagLen >= 1 && (t.tag[0] & 0x20) != 0;
}

// Küçük, işaretsiz tamsayı çözümü (güvenlik seviyesi/verifiedBootState için).
int32_t DecodeSmallInt(const uint8_t* v, size_t n) {
  int32_t out = 0;
  for (size_t k = 0; k < n && k < 4; k++) {
    out = static_cast<int32_t>((static_cast<uint32_t>(out) << 8) | v[k]);
  }
  return out;
}

// İlk üç çocuk [OCTET STRING, BOOLEAN, ENUMERATED] ise RootOfTrust'tur.
// (v3+ dördüncü verifiedBootHash alanına izin verilir.)
bool LooksLikeRootOfTrust(const uint8_t* p, size_t len) {
  Tlv c;
  size_t off = 0;
  const uint8_t want[3] = {0x04, 0x01, 0x0A};
  for (int n = 0; n < 3; n++) {
    if (off >= len) return false;
    if (!ReadTlv(p + off, len - off, &c)) return false;
    if (!(c.tagLen == 1 && c.tag[0] == want[n])) return false;
    off += c.totalLen;
  }
  return true;
}

bool ExtractRootOfTrust(const uint8_t* p, size_t len, KeyAttestationInfo* info) {
  Tlv c;
  size_t off = 0;
  int n = 0;
  while (off < len && n < 3) {
    if (!ReadTlv(p + off, len - off, &c)) break;
    if (TagByte(c, 0x01) && c.valueLen == 1) {
      info->deviceLocked = c.value[0] ? 1 : 0;
    } else if (TagByte(c, 0x0A) && c.valueLen >= 1) {
      info->verifiedBootState = DecodeSmallInt(c.value, c.valueLen);
    }
    off += c.totalLen;
    n++;
  }
  info->rootOfTrustPresent = true;
  return true;
}

// Tüm TLV'leri gez; RootOfTrust SEQUENCE'ını (şekil eşlemesi) bulur ve çıkarır.
void Walk(const uint8_t* p, size_t len, int depth, KeyAttestationInfo* info) {
  if (depth > kMaxDepth || info->rootOfTrustPresent) return;
  size_t off = 0;
  Tlv t;
  while (off < len) {
    if (!ReadTlv(p + off, len - off, &t)) return;
    if (TagByte(t, 0x30) && LooksLikeRootOfTrust(t.value, t.valueLen)) {
      ExtractRootOfTrust(t.value, t.valueLen, info);
      return;
    }
    if (IsConstructed(t)) {
      Walk(t.value, t.valueLen, depth + 1, info);
      if (info->rootOfTrustPresent) return;
    }
    off += t.totalLen;
  }
}

// KeyDescription başlığından güvenlik seviyeleri (en-iyi-çaba; INTEGER|ENUMERATED).
void ParseSecurityLevels(const uint8_t* p, size_t len, KeyAttestationInfo* info) {
  Tlv seq;
  if (!ReadTlv(p, len, &seq)) return;
  if (!TagByte(seq, 0x30)) return;
  size_t off = 0;
  Tlv c;
  int32_t fields[4] = {0, 0, 0, 0};
  int n = 0;
  while (off < seq.valueLen && n < 4) {
    if (!ReadTlv(seq.value + off, seq.valueLen - off, &c)) return;
    const bool numeric = TagByte(c, 0x02) || TagByte(c, 0x0A);
    if (!numeric || c.valueLen == 0 || c.valueLen > 4) return;
    fields[n] = DecodeSmallInt(c.value, c.valueLen);
    n++;
    off += c.totalLen;
  }
  if (n == 4) {
    info->attestationVersion = fields[0];
    info->attestationSecurityLevel = fields[1];
    info->keymasterSecurityLevel = fields[3];
  }
}

}  // namespace

KeyAttestationInfo ParseKeyAttestationExtension(const uint8_t* der,
                                                size_t len) noexcept {
  KeyAttestationInfo info;
  if (der == nullptr || len < 2) return info;

  const uint8_t* p = der;
  size_t rem = len;
  // getExtensionValue, KeyDescription'ı bir OCTET STRING içinde sarar.
  Tlv wrap;
  if (ReadTlv(p, rem, &wrap) && TagByte(wrap, 0x04)) {
    p = wrap.value;
    rem = wrap.valueLen;
  }
  Tlv outer;
  if (!ReadTlv(p, rem, &outer)) return info;
  info.parsed = true;  // yapı okunabildi

  Walk(p, rem, 0, &info);
  ParseSecurityLevels(p, rem, &info);
  return info;
}

}  // namespace xvault
