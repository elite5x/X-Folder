// Host testi: xvault::ParseKeyAttestationExtension (key_attestation.cpp).
//
// AMAÇ: 39fee09 commit mesajındaki "host-tested 9/9" iddiasını depoda GERÇEK
// kanıta bağlamak. Sentetik DER üretir; gerçek cihaz/TEE gerekmez.
//
// Doğrulanan sözleşme (bkz. key_attestation.h):
//   • geçerli KeyDescription → parsed=true, RootOfTrust bulunur
//   • verifiedBootState / deviceLocked doğru çözülür (Verified/SelfSigned/
//     Unverified/Failed)
//   • attestationSecurityLevel / keymasterSecurityLevel doğru çözülür
//   • getExtensionValue sarmalı (OCTET STRING) ve doğrudan KeyDescription
//   • v3+ dördüncü verifiedBootHash alanı tolere edilir
//   • bozuk/eksik/null girdide parsed=false + kBootUnknown (ASLA fırlatmaz)
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "xvault/key_attestation.h"

namespace {

int g_fail = 0;
int g_pass = 0;

void Check(const char* name, bool ok) {
  if (ok) {
    g_pass++;
    std::printf("PASS  %s\n", name);
  } else {
    g_fail++;
    std::printf("FAIL  %s\n", name);
  }
}

// ── DER üreticisi ────────────────────────────────────────────────────────────
void Put(std::vector<uint8_t>* b, uint8_t v) { b->push_back(v); }

void PutTag(std::vector<uint8_t>* b, const std::vector<uint8_t>& tag) {
  for (uint8_t t : tag) b->push_back(t);
}

// Uzunluk alanı: kısa biçim (<128) veya uzun biçim (≤4 bayt).
void PutLen(std::vector<uint8_t>* b, size_t n) {
  if (n < 0x80) {
    b->push_back(static_cast<uint8_t>(n));
    return;
  }
  uint8_t tmp[4];
  int k = 0;
  while (n > 0 && k < 4) {
    tmp[k++] = static_cast<uint8_t>(n & 0xff);
    n >>= 8;
  }
  b->push_back(static_cast<uint8_t>(0x80 | k));
  for (int i = k - 1; i >= 0; i--) b->push_back(tmp[i]);
}

// Basit TLV (tek bayt etiket).
std::vector<uint8_t> Tlv(uint8_t tag, const std::vector<uint8_t>& val) {
  std::vector<uint8_t> out;
  Put(&out, tag);
  PutLen(&out, val.size());
  out.insert(out.end(), val.begin(), val.end());
  return out;
}

std::vector<uint8_t> Seq(const std::vector<uint8_t>& body) {
  return Tlv(0x30, body);
}

std::vector<uint8_t> Concat(const std::vector<std::vector<uint8_t>>& parts) {
  std::vector<uint8_t> out;
  for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
  return out;
}

// dst'nin sonuna src'nin tamamını ekle.
void Append(std::vector<uint8_t>* dst, const std::vector<uint8_t>& src) {
  dst->insert(dst->end(), src.begin(), src.end());
}

// INTEGER / ENUMERATED (küçük, işaretsiz değer).
std::vector<uint8_t> Int(uint8_t tag, int32_t v) {
  std::vector<uint8_t> val;
  if (v == 0) {
    val.push_back(0);
  } else {
    uint32_t u = static_cast<uint32_t>(v);
    while (u > 0) {
      val.insert(val.begin(), static_cast<uint8_t>(u & 0xff));
      u >>= 8;
    }
  }
  return Tlv(tag, val);
}

// [704] EXPLICIT sarmalayıcı: yüksek etiket numarası (context|constructed).
//   704 = 0x2C0 → base-128: 0x85, 0x40  ⇒  etiket baytları BF 85 40
std::vector<uint8_t> Tag704(const std::vector<uint8_t>& body) {
  std::vector<uint8_t> out;
  const uint8_t tag[3] = {0xBF, 0x85, 0x40};
  PutTag(&out, std::vector<uint8_t>(tag, tag + 3));
  PutLen(&out, body.size());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

// RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked
//   BOOLEAN, verifiedBootState ENUMERATED [, verifiedBootHash OCTET STRING] }
std::vector<uint8_t> RootOfTrust(int32_t bootState, bool locked,
                                 bool withHash = false) {
  std::vector<uint8_t> body;
  const uint8_t key[2] = {0xAA, 0xBB};
  Append(&body, Tlv(0x04, std::vector<uint8_t>(key, key + 2)));
  const uint8_t lockedByte = locked ? 0xFF : 0x00;
  Append(&body, Tlv(0x01, std::vector<uint8_t>{lockedByte}));
  Append(&body, Int(0x0A, bootState));
  if (withHash) {
    const uint8_t h[4] = {1, 2, 3, 4};
    Append(&body, Tlv(0x04, std::vector<uint8_t>(h, h + 4)));
  }
  return Seq(body);
}

// Tam KeyDescription; rootOfTrust hardwareEnforced içinde.
std::vector<uint8_t> KeyDescription(int32_t attVer, int32_t attSec,
                                    int32_t kmSec, int32_t bootState,
                                    bool locked, bool withHash = false) {
  const std::vector<uint8_t> rot = RootOfTrust(bootState, locked, withHash);
  const std::vector<uint8_t> tag = Tag704(rot);
  std::vector<uint8_t> hw;
  Append(&hw, tag);
  const std::vector<std::vector<uint8_t>> fields = {
      Int(0x02, attVer),        // attestationVersion
      Int(0x0A, attSec),        // attestationSecurityLevel
      Int(0x02, 4),             // keymasterVersion
      Int(0x0A, kmSec),         // keymasterSecurityLevel
      Tlv(0x04, {1, 2, 3}),     // attestationChallenge
      Tlv(0x04, {}),            // uniqueId
      Seq({}),                  // softwareEnforced
      Seq(hw),                  // hardwareEnforced
  };
  return Seq(Concat(fields));
}

// getExtensionValue çıktısı: KeyDescription'ı OCTET STRING sarar.
std::vector<uint8_t> Wrapped(const std::vector<uint8_t>& kd) {
  return Tlv(0x04, kd);
}

}  // namespace

int main() {
  // ── 1) Tam geçerli: StrongBox + Verified + kilitli ──────────────────────
  {
    const std::vector<uint8_t> der = Wrapped(
        KeyDescription(3, xvault::kSecStrongBox, xvault::kSecStrongBox,
                       xvault::kBootVerified, true));
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("tam zincir: parsed", i.parsed);
    Check("tam zincir: rootOfTrust bulundu", i.rootOfTrustPresent);
    Check("tam zincir: Verified (0)", i.verifiedBootState == xvault::kBootVerified);
    Check("tam zincir: deviceLocked=1", i.deviceLocked == 1);
    Check("tam zincir: attestationSecurityLevel=StrongBox",
          i.attestationSecurityLevel == xvault::kSecStrongBox);
    Check("tam zincir: keymasterSecurityLevel=StrongBox",
          i.keymasterSecurityLevel == xvault::kSecStrongBox);
    Check("tam zincir: attestationVersion=3", i.attestationVersion == 3);
  }

  // ── 2) Doğrudan KeyDescription (OCTET STRING sarmalı YOK) ───────────────
  {
    const std::vector<uint8_t> der =
        KeyDescription(4, xvault::kSecTee, xvault::kSecTee,
                       xvault::kBootVerified, true);
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("sarmasız: parsed", i.parsed);
    Check("sarmasız: rootOfTrust bulundu", i.rootOfTrustPresent);
    Check("sarmasız: attestationSecurityLevel=TEE",
          i.attestationSecurityLevel == xvault::kSecTee);
    Check("sarmasız: keymasterSecurityLevel=TEE",
          i.keymasterSecurityLevel == xvault::kSecTee);
    Check("sarmasız: Verified", i.verifiedBootState == xvault::kBootVerified);
  }

  // ── 3) Kilit açık + doğrulanmamış boot (TURUNCU) ────────────────────────
  {
    const std::vector<uint8_t> der =
        KeyDescription(3, xvault::kSecSoftware, xvault::kSecSoftware,
                       xvault::kBootUnverified, false);
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("açık boot: Unverified (2)",
          i.verifiedBootState == xvault::kBootUnverified);
    Check("açık boot: deviceLocked=0", i.deviceLocked == 0);
    Check("açık boot: software seviye",
          i.attestationSecurityLevel == xvault::kSecSoftware);
  }

  // ── 4) verifiedBootState = Failed (KIRMIZI) ─────────────────────────────
  {
    const std::vector<uint8_t> der =
        KeyDescription(3, xvault::kSecTee, xvault::kSecTee,
                       xvault::kBootFailed, true);
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("Failed (3)", i.verifiedBootState == xvault::kBootFailed);
    Check("Failed: deviceLocked=1", i.deviceLocked == 1);
  }

  // ── 5) verifiedBootState = SelfSigned (SARI) ────────────────────────────
  {
    const std::vector<uint8_t> der =
        KeyDescription(3, xvault::kSecTee, xvault::kSecTee,
                       xvault::kBootSelfSigned, true);
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("SelfSigned (1)", i.verifiedBootState == xvault::kBootSelfSigned);
  }

  // ── 6) v3+ dördüncü verifiedBootHash alanı TOLERE edilir ────────────────
  {
    const std::vector<uint8_t> der =
        KeyDescription(3, xvault::kSecStrongBox, xvault::kSecStrongBox,
                       xvault::kBootVerified, true, /*withHash=*/true);
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("hash alanlı: parsed", i.parsed);
    Check("hash alanlı: rootOfTrust bulundu", i.rootOfTrustPresent);
    Check("hash alanlı: Verified", i.verifiedBootState == xvault::kBootVerified);
    Check("hash alanlı: deviceLocked=1", i.deviceLocked == 1);
  }

  // ── 7) Bozuk girdiler: ASLA fırlatmaz, parsed=false + Unknown ───────────
  {
    const xvault::KeyAttestationInfo nul =
        xvault::ParseKeyAttestationExtension(nullptr, 128);
    Check("null: parsed=false", !nul.parsed);
    Check("null: verifiedBootState=Unknown",
          nul.verifiedBootState == xvault::kBootUnknown);

    const xvault::KeyAttestationInfo zero =
        xvault::ParseKeyAttestationExtension(reinterpret_cast<const uint8_t*>(""), 0);
    Check("len=0: parsed=false", !zero.parsed);

    const uint8_t junk[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const xvault::KeyAttestationInfo j =
        xvault::ParseKeyAttestationExtension(junk, sizeof(junk));
    Check("junk: parsed=false", !j.parsed);
    Check("junk: rootOfTrust yok", !j.rootOfTrustPresent);
    Check("junk: verifiedBootState=Unknown",
          j.verifiedBootState == xvault::kBootUnknown);

    // Uzunluğu taşan TLV (sınır taşması).
    const uint8_t over[6] = {0x30, 0x7f, 1, 2, 3, 4};
    const xvault::KeyAttestationInfo o =
        xvault::ParseKeyAttestationExtension(over, sizeof(over));
    Check("taşma: parsed=false", !o.parsed);
    Check("taşma: Unknown", o.verifiedBootState == xvault::kBootUnknown);
  }

  // ── 8) RootOfTrust OLMADAN geçerli KeyDescription ───────────────────────
  {
    // hardwareEnforced boş AuthorizationList → rootOfTrust bulunamaz.
    const std::vector<std::vector<uint8_t>> fields = {
        Int(0x02, 3), Int(0x0A, xvault::kSecTee), Int(0x02, 4),
        Int(0x0A, xvault::kSecTee), Tlv(0x04, {1}), Tlv(0x04, {}),
        Seq({}), Seq({}),
    };
    const std::vector<uint8_t> der = Wrapped(Seq(Concat(fields)));
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("rootOfTrust yok: parsed=true (yapı okundu)", i.parsed);
    Check("rootOfTrust yok: rootOfTrustPresent=false", !i.rootOfTrustPresent);
    Check("rootOfTrust yok: Unknown", i.verifiedBootState == xvault::kBootUnknown);
    Check("rootOfTrust yok: seviye çözüldü",
          i.attestationSecurityLevel == xvault::kSecTee);
  }

  // ── 9) Yüksek-etiket sarmalayıcı doğru geziliyor ────────────────────────
  {
    // [704] sarmalayıcısı DOĞRUDAN (KeyDescription olmadan) verilse bile
    // Walk onu constructed görüp içine girmeli.
    std::vector<uint8_t> der = Tag704(RootOfTrust(xvault::kBootVerified, true));
    const xvault::KeyAttestationInfo i =
        xvault::ParseKeyAttestationExtension(der.data(), der.size());
    Check("[704] tek başına: rootOfTrust bulundu", i.rootOfTrustPresent);
    Check("[704] tek başına: Verified", i.verifiedBootState == xvault::kBootVerified);
    Check("[704] tek başına: deviceLocked=1", i.deviceLocked == 1);
  }

  std::printf("\n%d geçti, %d başarısız\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
